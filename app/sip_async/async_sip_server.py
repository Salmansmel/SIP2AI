"""Async SIP server with TaskGroup.

Main entry point for SIP functionality - listens for INVITE requests
and creates AsyncCall instances.
"""

import asyncio
import hashlib
import random
from typing import Callable, Optional, Any
import os, uuid, hashlib, re
from app.sip_async.sip_protocol import SIPMessageType
import re
from app.config import config
import structlog

from app.sip_async.async_call import AsyncCall
from app.sip_async.sip_protocol import SIPMessage, SIPMethod, SIPMessageType, SIPProtocol

logger = structlog.get_logger(__name__)


class AsyncSIPServer:
    """Async SIP server using TaskGroup.

    Listens for incoming INVITE requests and creates AsyncCall instances.
    """

    def __init__(
        self,
        host: str,
        port: int,
        call_callback: Optional[Callable[[AsyncCall], None]] = None
    ):
        """Initialize SIP server.

        Args:
            host: Local IP address to bind
            port: SIP port (usually 5060)
            call_callback: Optional callback when call is created
        """
        self.host = host
        self.port = port
        self.call_callback = call_callback

        self.transport: Optional[asyncio.DatagramTransport] = None
        self.protocol: Optional[SIPProtocol] = None

        # Active calls
        self.active_calls: dict[str, AsyncCall] = {}
        self._calls_lock = asyncio.Lock()

        # RTP port pool (10000-20000)
        self._rtp_port_min = 10000
        self._rtp_port_max = 20000
        self._allocated_ports: set[int] = set()
        self._port_lock = asyncio.Lock()

        self._running = False

    async def start(self) -> None:
        """Start SIP server (create UDP endpoint with reuse enabled)."""
        import socket
        loop = asyncio.get_running_loop()

        # 1. إنشاء السوكيت يدوياً وتفعيل خيار إعادة الاستخدام
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        # ربط السوكيت بالمنفذ
        sock.bind((self.host, self.port))
        sock.setblocking(False)

        # 2. إخبار asyncio باستخدام هذا السوكيت الجاهز
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: SIPProtocol(self),
            sock=sock  # استخدام السوكيت الجاهز بدلاً من local_addr
        )

        self.transport = transport
        self.protocol = protocol
        self._running = True

        logger.info("SIP server started", host=self.host, port=self.port)

    async def run(self) -> None:
        """Run SIP server (monitor active calls)."""
        await self.start()

        logger.info("SIP server running - waiting for INVITE requests")

        try:
            # Keep running and monitor active calls
            while self._running:
                await asyncio.sleep(1)

                # Clean up completed calls (thread-safe)
                async with self._calls_lock:
                    # Create snapshot to avoid dict modification during iteration
                    ended_calls = [
                        call_id for call_id, call in list(self.active_calls.items())
                        if not call._running
                    ]

                    # Collect calls to release ports
                    calls_to_release = []
                    for call_id in ended_calls:
                        call = self.active_calls.pop(call_id)
                        calls_to_release.append(call)

                        logger.info(
                            "Call removed from active calls",
                            call_id=call_id,
                            active_count=len(self.active_calls)
                        )

                # Free RTP ports outside the calls_lock (avoid nested locks)
                for call in calls_to_release:
                    await self.release_rtp_port(call.local_rtp_port)

        finally:
            await self.stop()

    async def stop(self) -> None:
        """Stop SIP server."""
        self._running = False

        # Stop all active calls
        for call in list(self.active_calls.values()):
            await call.stop()

        if self.transport:
            self.transport.close()

        logger.info("SIP server stopped")

    async def allocate_rtp_port(self) -> int:
        """Allocate RTP port from pool (thread-safe).

        Returns:
            Available RTP port number
        """
        async with self._port_lock:
            # Try random ports first
            for _ in range(100):
                port = random.randint(self._rtp_port_min, self._rtp_port_max)
                if port not in self._allocated_ports:
                    self._allocated_ports.add(port)
                    return port

            # Fallback: linear search
            for port in range(self._rtp_port_min, self._rtp_port_max):
                if port not in self._allocated_ports:
                    self._allocated_ports.add(port)
                    return port

            raise RuntimeError("No RTP ports available")

    async def release_rtp_port(self, port: int) -> None:
        """Release RTP port back to pool (thread-safe).

        Args:
            port: RTP port to release
        """
        async with self._port_lock:
            if port in self._allocated_ports:
                self._allocated_ports.remove(port)

    def _is_trusted_source(self, addr: tuple[str, int]) -> bool:
        """Return True if the packet came from a SIP peer we trust.

        Trusted = SIP_TRUSTED_PEERS plus the configured registrar. If neither is
        configured we cannot enforce anything, so allow rather than break an
        unconfigured deployment.
        """
        allowed = set(config.sip.trusted_peers or [])
        if config.sip.registrar_ip:
            allowed.add(config.sip.registrar_ip)
        if not allowed:
            return True
        return addr[0] in allowed

    async def handle_message(self, msg, addr: tuple[str, int]) -> None:
        from app.sip_async.sip_protocol import SIPMessageType

        # --- Handle Authentication Responses (401 / 407) ---
        if msg.message_type == SIPMessageType.RESPONSE:
            cseq_data = msg.headers.get("CSeq", {})
            cseq_method = cseq_data.get("method", "") if isinstance(cseq_data, dict) else str(cseq_data).split()[-1]

            # Log every response so we can see how 3CX answers our REFER
            # (202 = accepted; 481/403/4xx = rejected → call falls back to 555 voicemail).
            logger.info(
                "Received SIP response",
                status=msg.status_code,
                status_text=msg.status_text,
                cseq_method=cseq_method,
                call_id=msg.headers.get("Call-ID"),
            )

            # Catch Auth Challenges (401 or 407)
            if msg.status_code in (401, 407):
                # Only the PBX may challenge us. Answering a forged challenge would
                # hand the attacker MD5(auth_id:realm:password) over an attacker-chosen
                # realm/nonce, enabling offline cracking of SIP_PASSWORD.
                if not self._is_trusted_source(addr):
                    logger.warning(
                        "Ignored auth challenge from untrusted source",
                        source_ip=addr[0],
                        status=msg.status_code,
                        cseq_method=cseq_method,
                    )
                    return

                if cseq_method == "REGISTER":
                    logger.info(f"Received {msg.status_code} Auth Challenge for REGISTER")
                    await self.handle_register_auth(msg, addr)
                    return
                elif cseq_method == "REFER":
                    logger.info(f"Received {msg.status_code} Auth Challenge for REFER")
                    call_id = msg.headers.get("Call-ID")
                    # Forward the challenge to the specific call session
                    if call_id in self.active_calls:
                        await self.active_calls[call_id].handle_refer_auth(msg)
                    return

        # --- Handle Incoming Requests (NOTIFY / BYE auto-replies) ---
        # --- Handle Incoming Requests (NOTIFY / BYE auto-replies) ---
        if msg.message_type == SIPMessageType.REQUEST:
            
            method_str = str(msg.method.value) if hasattr(msg.method, 'value') else str(msg.method)
            call_id = msg.headers.get("Call-ID")

            if method_str.upper() in ["NOTIFY", "BYE"]:
                # 🛡️ 0. رفض الطلبات من مصادر غير موثوقة (منع إنهاء المكالمات بالتزوير)
                # A forged BYE with a sniffed Call-ID would otherwise drop a live call.
                if not self._is_trusted_source(addr):
                    logger.warning(
                        "Ignored in-dialog request from untrusted source",
                        source_ip=addr[0],
                        method=method_str,
                        call_id=call_id,
                    )
                    return

                # 🛡️ 1. الحماية من (SIP Ping): التأكد من وجود المكالمة فعلاً وبشكل آمن (Thread-safe)
                async with self._calls_lock:
                    is_active = call_id in self.active_calls

                if not is_active:
                    logger.debug(f"Ignored {method_str} for unknown Call-ID: {call_id}")
                    # الرد بـ 481 هو المعيار الصحيح في SIP للمكالمات غير المعروفة
                    await self._send_error_response(msg, addr, 481, "Call/Transaction Does Not Exist")
                    return

                # 2. Handle NOTIFY
                if method_str.upper() == "NOTIFY":
                    logger.info(
                        "Received NOTIFY (transfer progress)",
                        call_id=call_id,
                        sipfrag=(msg.body or "").strip()[:200],
                    )
                    notify_ok = (
                        f"SIP/2.0 200 OK\r\n"
                        f"Via: {msg.headers.get('Via')}\r\n"
                        f"To: {msg.headers.get('To')}\r\n"
                        f"From: {msg.headers.get('From')}\r\n"
                        f"Call-ID: {call_id}\r\n"
                        f"CSeq: {msg.headers.get('CSeq')}\r\n"
                        f"Content-Length: 0\r\n\r\n"
                    )
                    self.transport.sendto(notify_ok.encode('utf-8'), addr)
                    return
                
                # 3. Handle BYE
                elif method_str.upper() == "BYE":
                    logger.info("Received BYE, acknowledging disconnect")
                    bye_ok = (
                        f"SIP/2.0 200 OK\r\n"
                        f"Via: {msg.headers.get('Via')}\r\n"
                        f"To: {msg.headers.get('To')}\r\n"
                        f"From: {msg.headers.get('From')}\r\n"
                        f"Call-ID: {call_id}\r\n"
                        f"CSeq: {msg.headers.get('CSeq')}\r\n"
                        f"Content-Length: 0\r\n\r\n"
                    )
                    self.transport.sendto(bye_ok.encode('utf-8'), addr)
                    
                    # 🛡️ 4. إصلاح الـ (Race Condition) و (Encapsulation)
                    async with self._calls_lock:
                        call = self.active_calls.pop(call_id, None)
                    
                    if call:
                        # 🛡️ 5. إغلاق آمن ومراقب (Monitored Task) دون تغيير المتغيرات الداخلية للكلاس
                        stop_task = asyncio.create_task(call.stop())
                        stop_task.add_done_callback(
                            lambda t: logger.error(f"Error stopping call: {t.exception()}") if t.exception() else None
                        )
                    return
        # --- Standard Protocol Routing ---
        """Handle incoming SIP message."""
        try:
            if msg.message_type == SIPMessageType.REQUEST:
                await self._handle_request(msg, addr)
            elif msg.message_type == SIPMessageType.RESPONSE:
                await self._handle_response(msg, addr)

        except Exception as e:
            logger.error(
                "Error handling SIP message",
                error=str(e),
                method=msg.method,
                status=msg.status_code,
                exc_info=True
            )

    async def _handle_request(self, msg: SIPMessage, addr: tuple) -> None:
        """Handle SIP request.

        Args:
            msg: SIP request message
            addr: Source address
        """
        if msg.method == SIPMethod.INVITE:
            await self._handle_invite(msg, addr)

        elif msg.method == SIPMethod.ACK:
            logger.debug("Received ACK", call_id=msg.headers.get("Call-ID"))
            # ACK is for 200 OK confirmation - no action needed

        elif msg.method == SIPMethod.BYE:
            await self._handle_bye(msg, addr)
        
        # 🟢 إضافة دعم رسائل OPTIONS (فحص الصحة من 3CX)
        elif msg.method == SIPMethod.OPTIONS:
            await self._handle_options(msg, addr)

        # 🟢 إضافة دعم رسائل CANCEL (إلغاء المكالمة قبل الرد)
        elif msg.method == SIPMethod.CANCEL:
            await self._handle_cancel(msg, addr)

        else:
            logger.warning("Unsupported SIP method", method=msg.method)

    async def _handle_invite(self, invite: SIPMessage, addr: tuple) -> None:
        """Handle INVITE request (create call)."""
        call_id = invite.headers.get("Call-ID", "")
        source_ip = addr[0]

        logger.info(
            "Incoming INVITE",
            call_id=call_id,
            from_addr=addr,
            from_uri=invite.headers.get("From", {}).get("address")
        )

        # 🛡️ 1. IP Whitelisting (التحقق من قائمة السماح)
        if config.sip.trusted_peers and source_ip not in config.sip.trusted_peers:
            logger.warning(
                "Rejected INVITE from untrusted source",
                source_ip=source_ip,
                call_id=call_id
            )
            await self._send_error_response(invite, addr, 403, "Forbidden")
            return

        # 🛡️ 2. Admission Control (منع حجب الخدمة عبر تقييد عدد المكالمات)
        async with self._calls_lock:
            active_count = len(self.active_calls)
            
        if active_count >= config.system.max_concurrent_calls:
            logger.warning(
                "Rejected INVITE, max concurrent calls reached",
                active_calls=active_count,
                max_calls=config.system.max_concurrent_calls,
                call_id=call_id
            )
            await self._send_error_response(invite, addr, 486, "Busy Here")
            return

        local_rtp_port = None
        try:
            # Allocate RTP port (thread-safe)
            local_rtp_port = await self.allocate_rtp_port()

            # Create call
            call = AsyncCall(
                invite=invite,
                sip_server=self,
                local_ip=config.sip.local_ip or self.host, # استخدام الآيبي من الإعدادات إن وُجد
                local_rtp_port=local_rtp_port
            )

            # Store call (thread-safe)
            async with self._calls_lock:
                self.active_calls[call_id] = call

            # Accept call (send 200 OK)
            await call.accept()

            # Notify callback
            if self.call_callback:
                task = asyncio.create_task(
                    self._run_call_callback(call),
                    name=f"call-{call_id[:8]}"
                )
                task.add_done_callback(self._handle_call_task_done)

        except Exception as e:
            logger.error(
                "Failed to handle INVITE",
                call_id=call_id,
                error=str(e),
                exc_info=True
            )
            if local_rtp_port is not None:
                await self.release_rtp_port(local_rtp_port)
            await self._send_error_response(invite, addr, 500, "Internal Server Error")

    async def _run_call_callback(self, call: AsyncCall) -> None:
        """Run call callback and start call.

        Args:
            call: AsyncCall instance
        """
        try:
            # Callback should setup AudioAdapter and CallSession
            if self.call_callback:
                result = self.call_callback(call)
                # Handle async callbacks
                if asyncio.iscoroutine(result):
                    await result

            # Start call (runs in background)
            await call.run()

        except Exception as e:
            logger.error(
                "Call callback/run error",
                call_id=call.call_id,
                error=str(e),
                exc_info=True
            )

    def _handle_call_task_done(self, task: asyncio.Task) -> None:
        """Handle call task completion and check for exceptions.

        Args:
            task: Completed task
        """
        try:
            # Check if task raised an exception
            task.result()
        except asyncio.CancelledError:
            # Task was cancelled - this is normal during shutdown
            pass
        except Exception as e:
            # Unexpected exception - log it
            logger.error(
                "Unhandled exception in call task",
                error=str(e),
                exc_info=e,
                task_name=task.get_name()
            )

    @staticmethod
    def _format_sip_header(header_name: str, header_value: Any) -> list[str]: # كانت any
        """Format parsed SIP header value to proper SIP format.

        Args:
            header_name: Header name (e.g., "Via", "From")
            header_value: Parsed header value (dict/list from SIPMessage parser)

        Returns:
            List of formatted header lines (Via can have multiple)
        """
        if header_name == "Via":
            # Via is a list of dicts: [{"type": "SIP/2.0/UDP", "address": ("host", "port"), "branch": "..."}]
            lines = []
            for via in header_value:
                via_line = f"{via['type']} {via['address'][0]}:{via['address'][1]}"
                # Add parameters (branch, rport, etc.)
                for k, v in via.items():
                    if k not in ('type', 'address'):
                        if v is not None:
                            via_line += f";{k}={v}"
                        else:
                            via_line += f";{k}"
                lines.append(f"Via: {via_line}")
            return lines

        elif header_name in ("From", "To"):
            # From/To are dicts: {"raw": "...", "tag": "...", "address": "user@host", "display_name": "..."}
            # Use raw value if available, otherwise reconstruct
            if "raw" in header_value and header_value["raw"]:
                line = header_value["raw"]
            else:
                line = f"<sip:{header_value['address']}>"

            # Add tag if present
            if header_value.get('tag'):
                line += f";tag={header_value['tag']}"

            return [f"{header_name}: {line}"]

        elif header_name == "CSeq":
            # CSeq is a dict: {"number": 123, "method": "BYE"}
            return [f"CSeq: {header_value['number']} {header_value['method']}"]

        elif header_name == "Call-ID":
            # Call-ID is a string
            return [f"Call-ID: {header_value}"]

        else:
            # Fallback for unknown headers
            return [f"{header_name}: {header_value}"]

    async def _handle_bye(self, bye: SIPMessage, addr: tuple) -> None:
        """Handle BYE request (hangup).

        Args:
            bye: BYE message
            addr: Source address
        """
        call_id = bye.headers.get("Call-ID", "")

        logger.info("Received BYE", call_id=call_id)

        # Find and stop call (thread-safe)
        async with self._calls_lock:
            call = self.active_calls.get(call_id)

        if call:
            await call.stop()

        # Build 200 OK with properly formatted headers (RFC 3261)
        lines = ["SIP/2.0 200 OK"]

        # Copy required headers from request with proper formatting
        for header in ["Via", "From", "To", "Call-ID", "CSeq"]:
            if header in bye.headers:
                lines.extend(self._format_sip_header(header, bye.headers[header]))

        lines.append("Content-Length: 0")
        lines.append("")  # Empty line before body

        response = '\r\n'.join(lines).encode('utf-8')
        await self.send_message(response, addr)

        logger.debug("Sent 200 OK for BYE", call_id=call_id)
    
    async def _handle_options(self, msg: SIPMessage, addr: tuple) -> None:
        """Handle OPTIONS request (health check ping from PBX)."""
        logger.debug("Received OPTIONS ping, sending 200 OK", call_id=msg.headers.get("Call-ID"))
        
        lines = ["SIP/2.0 200 OK"]
        for header in ["Via", "From", "To", "Call-ID", "CSeq"]:
            if header in msg.headers:
                lines.extend(self._format_sip_header(header, msg.headers[header]))
                
        # إخبار البدالة بالقدرات التي يدعمها خادمنا
        lines.append("Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REFER, NOTIFY")
        lines.append("Supported: replaces, timer")
        lines.append("Content-Length: 0")
        lines.append("")
        
        response = '\r\n'.join(lines).encode('utf-8')
        await self.send_message(response, addr)

    async def _handle_cancel(self, msg: SIPMessage, addr: tuple) -> None:
        """Handle incoming CANCEL requests (Client hung up before we answered)."""
        call_id = msg.headers.get("Call-ID", "")

        # 🛡️ رفض CANCEL من مصادر غير موثوقة (منع إلغاء المكالمات بالتزوير)
        if not self._is_trusted_source(addr):
            logger.warning(
                "Ignored CANCEL from untrusted source",
                source_ip=addr[0],
                call_id=call_id,
            )
            return

        logger.info("Received CANCEL", call_id=call_id)

        # 1. إرسال رد 200 OK لطلب الـ CANCEL نفسه (لكي تعرف البدالة أننا استلمنا الإلغاء)
        cancel_ok_response = (
            f"SIP/2.0 200 OK\r\n"
            f"Via: {msg.headers.get('Via', '')}\r\n"
            f"To: {msg.headers.get('To', '')}\r\n"
            f"From: {msg.headers.get('From', '')}\r\n"
            f"Call-ID: {call_id}\r\n"
            f"CSeq: {msg.headers.get('CSeq', '')}\r\n"  # رقم + كلمة CANCEL
            f"Content-Length: 0\r\n\r\n"
        )
        await self.send_message(cancel_ok_response.encode('utf-8'), addr)

        # 2. إنهاء المكالمة المعلقة وإرسال 487 Request Terminated للـ INVITE
        async with self._calls_lock:
            call = self.active_calls.pop(call_id, None)

        if call:
            # استخراج رقم CSeq الخاص بالـ INVITE الأصلي
            cseq_raw = msg.headers.get('CSeq', '')
            cseq_number = str(cseq_raw).split()[0] if str(cseq_raw).strip() else "1"

            terminated_487_response = (
                f"SIP/2.0 487 Request Terminated\r\n"
                f"Via: {msg.headers.get('Via', '')}\r\n"
                f"To: {msg.headers.get('To', '')}\r\n"
                f"From: {msg.headers.get('From', '')}\r\n"
                f"Call-ID: {call_id}\r\n"
                f"CSeq: {cseq_number} INVITE\r\n"  # يجب أن نرد على الـ INVITE نفسه
                f"Content-Length: 0\r\n\r\n"
            )

            await self.send_message(terminated_487_response.encode('utf-8'), addr)
            logger.info("Sent 487 Request Terminated to pending INVITE", call_id=call_id)

            # 3. تنظيف الذاكرة وإغلاق جلسة الذكاء الاصطناعي
            await call.stop()
            logger.info("Cleaned up cancelled call", call_id=call_id)
        else:
            logger.warning("CANCEL for unknown or already answered call", call_id=call_id)
    async def _send_error_response(self, request: SIPMessage, addr: tuple, status_code: int, status_text: str) -> None:
        """إرسال رد خطأ لرسائل الـ SIP (مثل 403 أو 486)."""
        lines = [f"SIP/2.0 {status_code} {status_text}"]

        for header in ["Via", "From", "To", "Call-ID", "CSeq"]:
            if header in request.headers:
                lines.extend(self._format_sip_header(header, request.headers[header]))

        lines.append("Content-Length: 0")
        lines.append("")  # سطر فارغ قبل الـ Body

        response = '\r\n'.join(lines).encode('utf-8')
        await self.send_message(response, addr)
        logger.debug(f"Sent {status_code} {status_text}", call_id=request.headers.get("Call-ID"))

    async def _handle_response(self, response: SIPMessage, addr: tuple) -> None:
        """Handle SIP response.

        Args:
            response: SIP response message
            addr: Source address
        """
        logger.debug(
            "Received SIP response",
            status=response.status_code,
            status_text=response.status_text
        )
        # We don't initiate calls, so no response handling needed

    async def send_message(self, data: bytes, addr: tuple) -> None:
        """Send SIP message.

        Args:
            data: Raw SIP message bytes
            addr: Destination address
        """
        if self.transport:
            self.transport.sendto(data, addr)
        else:
            logger.error("Cannot send message - transport not ready")


    async def register_extension(self):
        """Phase 1: Send initial clean REGISTER to trigger 401 Challenge."""
        from app.config import config
        import uuid, socket
        
        # 🛡️ إيقاف الإرسال إذا كان التسجيل معطلاً في الإعدادات
        if not config.sip.register_enabled:
            return
            
        user = config.sip.user
        registrar = config.sip.registrar
        # URIs use the FQDN (registrar); packets go to the real IP (registrar_ip),
        # falling back to the FQDN only if no IP is configured.
        registrar_ip = config.sip.registrar_ip or registrar

        # 🌐 استخدام الـ IP المحلي من الإعدادات أو اكتشافه تلقائياً
        if config.sip.local_ip:
            local_ip = config.sip.local_ip
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(('8.8.8.8', 1))
                local_ip = s.getsockname()[0]
            except Exception:
                local_ip = '127.0.0.1'
            finally:
                s.close()

        # Added Max-Forwards, User-Agent, and rport to ensure 3CX compliance
        register_msg = (
            f"REGISTER sip:{registrar} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {local_ip}:{self.port};branch=z9hG4bK-reg-1;rport\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <sip:{user}@{registrar}>;tag={uuid.uuid4().hex[:8]}\r\n"
            f"To: <sip:{user}@{registrar}>\r\n"
            f"Call-ID: {uuid.uuid4().hex}\r\n"
            f"CSeq: 1 REGISTER\r\n"
            f"Contact: <sip:{user}@{local_ip}:{self.port}>\r\n"
            f"User-Agent: Custom-AI-Bridge\r\n"
            f"Expires: 3600\r\n"
            f"Content-Length: 0\r\n\r\n"
        )
        self.transport.sendto(register_msg.encode('utf-8'), (registrar_ip, 5060))
        logger.info("Sent Initial Clean REGISTER", user=user)

    async def handle_register_auth(self, msg, addr):
        """Phase 2: Respond to 401/407 Challenge with MD5 encrypted password."""
        from app.config import config
        import uuid, hashlib, re, socket
        
        user = config.sip.user
        auth_id = config.sip.auth_id
        password = config.sip.password
        registrar = config.sip.registrar
        registrar_ip = config.sip.registrar_ip or registrar

        # 🌐 استخدام الـ IP المحلي من الإعدادات أو اكتشافه تلقائياً
        if config.sip.local_ip:
            local_ip = config.sip.local_ip
        else:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(('8.8.8.8', 1)) 
                local_ip = s.getsockname()[0]
            except Exception:
                local_ip = '127.0.0.1'
            finally:
                s.close()

        # Dynamically handle either 407 Proxy or 401 WWW authentication headers
        auth_header = msg.headers.get("Proxy-Authenticate", "")
        response_header_name = "Proxy-Authorization"
        
        if not auth_header:
            auth_header = msg.headers.get("WWW-Authenticate", "")
            response_header_name = "Authorization"
            
        if not auth_header:
            logger.error("No Auth header found in SIP parser dictionaries!")
            # Fallback if parser changes casing
            for key, val in msg.headers.items():
                if key.lower() in ("proxy-authenticate", "www-authenticate"):
                    auth_header = val
                    response_header_name = "Proxy-Authorization" if "proxy" in key.lower() else "Authorization"
                    break

        realm_match = re.search(r'realm="([^"]+)"', str(auth_header))
        nonce_match = re.search(r'nonce="([^"]+)"', str(auth_header))
        
        if not realm_match or not nonce_match:
            logger.error("Could not parse realm or nonce from header!")
            return
            
        realm = realm_match.group(1)
        nonce = nonce_match.group(1)
        
        ha1 = hashlib.md5(f"{auth_id}:{realm}:{password}".encode('utf-8')).hexdigest()
        ha2 = hashlib.md5(f"REGISTER:sip:{registrar}".encode('utf-8')).hexdigest()
        response_hash = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode('utf-8')).hexdigest()
        
        call_id = msg.headers.get("Call-ID")
        
        register_msg = (
            f"REGISTER sip:{registrar} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {local_ip}:{self.port};branch=z9hG4bK-reg-2;rport\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <sip:{user}@{registrar}>;tag={uuid.uuid4().hex[:8]}\r\n"
            f"To: <sip:{user}@{registrar}>\r\n"
            f"Call-ID: {call_id}\r\n"
            f"CSeq: 2 REGISTER\r\n"
            f"{response_header_name}: Digest username=\"{auth_id}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"sip:{registrar}\", response=\"{response_hash}\", algorithm=MD5\r\n"
            f"Contact: <sip:{user}@{local_ip}:{self.port}>\r\n"
            f"User-Agent: Custom-AI-Bridge\r\n"
            f"Expires: 3600\r\n"
            f"Content-Length: 0\r\n\r\n"
        )
        self.transport.sendto(register_msg.encode('utf-8'), (registrar_ip, 5060))
        logger.info(f"Sent Authenticated REGISTER (responding to {msg.status_code})", user=user)