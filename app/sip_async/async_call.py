"""Async call abstraction with TaskGroup.

Manages a single SIP call with RTP session, audio bridge, and AI integration.
"""

import asyncio
from typing import TYPE_CHECKING, Optional

import structlog

from app.sip_async.audio_bridge import RTPAudioBridge
from app.sip_async.rtp_session import PortBindError, RTPSession
from app.sip_async.sdp import build_sdp, extract_remote_rtp_info, parse_sdp
from app.sip_async.sip_protocol import SIPDialog, SIPMessage, SIPMethod

if TYPE_CHECKING:
    from app.bridge import AudioAdapter, CallSession
    from app.sip_async.async_sip_server import AsyncSIPServer

logger = structlog.get_logger(__name__)


class AsyncCall:
    """Async SIP call with TaskGroup lifecycle management."""

    def __init__(
        self,
        invite: SIPMessage,
        sip_server: 'AsyncSIPServer',
        local_ip: str,
        local_rtp_port: int
    ):
        """Initialize call from INVITE request.

        Args:
            invite: SIP INVITE message
            sip_server: Parent SIP server
            local_ip: Local IP address for SDP
            local_rtp_port: Allocated RTP port
        """
        self.invite = invite
        self.sip = sip_server
        self.local_ip = local_ip
        self.local_rtp_port = local_rtp_port

        # Parse SDP from INVITE
        sdp = parse_sdp(invite.body)
        remote_ip, remote_port = extract_remote_rtp_info(sdp)

        if not remote_ip or not remote_port:
            raise ValueError("Cannot extract RTP info from INVITE SDP")

        self.remote_rtp_addr = (remote_ip, remote_port)

        # Create SIP dialog
        local_uri = f"{self.local_ip}:{self.sip.port}"
        self.dialog = SIPDialog.from_invite(invite, local_uri)

        # Call ID for logging
        self.call_id = self.dialog.call_id

        # Components (set by caller)
        self.rtp_session: Optional[RTPSession] = None
        self.audio_adapter: Optional['AudioAdapter'] = None
        self.audio_bridge: Optional[RTPAudioBridge] = None
        self.call_session: Optional['CallSession'] = None  # AI session

        self._running = False
        self._session_task: Optional[asyncio.Task] = None
        # أضف هذين السطرين لمنع الـ AttributeError
        self.cseq = 100  # بداية رقم تسلسلي للطلبات الصادرة مثل REFER
        self.logger = logger.bind(call_id=self.call_id) if hasattr(self, 'call_id') else logger

    async def setup(
        self,
        audio_adapter: 'AudioAdapter',
        call_session: 'CallSession'
    ) -> None:
        """Setup call components.

        Args:
            audio_adapter: Audio adapter for AI integration
            call_session: AI call session
        """
        # Create RTP session
        self.rtp_session = RTPSession(
            local_port=self.local_rtp_port,
            remote_addr=self.remote_rtp_addr
        )

        # Create audio bridge
        self.audio_adapter = audio_adapter
        self.audio_bridge = RTPAudioBridge(self.rtp_session, audio_adapter)

        # Store AI session
        self.call_session = call_session

        logger.info(
            "Call setup complete",
            call_id=self.call_id,
            local_rtp_port=self.local_rtp_port,
            remote_rtp_addr=self.remote_rtp_addr
        )

    async def accept(self) -> None:
        """Accept call and send 200 OK."""
        # Build SDP answer
        sdp_body = build_sdp(
            local_ip=self.local_ip,
            local_port=self.local_rtp_port
        )

        # Build 200 OK response
        response = self._build_200_ok(sdp_body)

        # Send via SIP server
        await self.sip.send_message(response, self.invite.remote_addr)

        logger.info("Call accepted - 200 OK sent", call_id=self.call_id)

    def _build_200_ok(self, sdp_body: str) -> bytes:
        """Build 200 OK response with proper headers from INVITE."""
        lines = [
            "SIP/2.0 200 OK",
        ]

        # Copy Via headers from INVITE
        if "Via" in self.invite.headers:
            for via in self.invite.headers["Via"]:
                via_line = f"{via['type']} {via['address'][0]}:{via['address'][1]}"
                # Add parameters
                for k, v in via.items():
                    if k not in ('type', 'address'):
                        if v is not None:
                            via_line += f";{k}={v}"
                        else:
                            via_line += f";{k}"
                lines.append(f"Via: {via_line}")

        # From header (copy from INVITE)
        if "From" in self.invite.headers:
            from_hdr = self.invite.headers["From"]
            from_line = f"<sip:{from_hdr['address']}>"
            if from_hdr.get('tag'):
                from_line += f";tag={from_hdr['tag']}"
            lines.append(f"From: {from_line}")

        # To header (add our tag)
        if "To" in self.invite.headers:
            to_hdr = self.invite.headers["To"]
            to_line = f"<sip:{to_hdr['address']}>;tag={self.dialog.local_tag}"
            lines.append(f"To: {to_line}")

        # Call-ID (copy from INVITE)
        lines.append(f"Call-ID: {self.call_id}")

        # CSeq (copy from INVITE)
        if "CSeq" in self.invite.headers:
            cseq = self.invite.headers["CSeq"]
            lines.append(f"CSeq: {cseq['number']} {cseq['method']}")

        # Contact
        lines.append(f"Contact: <sip:{self.local_ip}:{self.sip.port}>")

        # Content headers
        lines.append("Content-Type: application/sdp")
        lines.append(f"Content-Length: {len(sdp_body)}")
        lines.append("")  # Empty line before body
        lines.append(sdp_body)

        return '\r\n'.join(lines).encode('utf-8')

    async def run(self) -> None:
        """Run call with TaskGroup (manages all call tasks).

        Includes retry logic for RTP port binding failures.
        """
        if not self.rtp_session or not self.audio_bridge or not self.call_session:
            raise RuntimeError("Call not fully setup - call setup() first")

        self._running = True

        logger.info("Call starting", call_id=self.call_id)

        # Retry port binding up to 3 times
        max_retries = 3
        should_continue = True

        for attempt in range(max_retries):
            if not should_continue:
                break

            try:
                async with asyncio.TaskGroup() as tg:
                    # RTP session
                    tg.create_task(
                        self.rtp_session.run(),
                        name=f"rtp-{self.call_id[:8]}"
                    )

                    # Audio bridge
                    tg.create_task(
                        self.audio_bridge.run(),
                        name=f"bridge-{self.call_id[:8]}"
                    )

                    # AI session
                    self._session_task = tg.create_task(
                        self.call_session.start(),
                        name=f"session-{self.call_id[:8]}"
                    )

                    logger.info("Call TaskGroup started", call_id=self.call_id)

                # Tasks completed normally
                should_continue = False

            except* PortBindError as eg:
                # RTP port binding failed
                port_error = eg.exceptions[0]
                logger.warning(
                    "RTP port bind failed, retrying with new port",
                    call_id=self.call_id,
                    failed_port=port_error.port,
                    attempt=attempt + 1,
                    max_retries=max_retries
                )

                if attempt < max_retries - 1:
                    # Release failed port and allocate new one
                    await self.sip.release_rtp_port(port_error.port)
                    new_port = await self.sip.allocate_rtp_port()

                    # Update RTP session with new port
                    self.rtp_session.update_port(new_port)
                    self.local_rtp_port = new_port

                    logger.info(
                        "Retrying with new RTP port",
                        call_id=self.call_id,
                        new_port=new_port
                    )
                else:
                    # Max retries exceeded
                    logger.error(
                        "Max RTP port bind retries exceeded",
                        call_id=self.call_id,
                        max_retries=max_retries
                    )
                    should_continue = False
                    raise

            except* asyncio.CancelledError:
                # Normal cancellation during shutdown
                logger.debug("Call tasks cancelled (normal shutdown)", call_id=self.call_id)
                should_continue = False

            except* Exception as eg:
                # Unexpected exceptions
                logger.error(
                    "Call TaskGroup exceptions",
                    call_id=self.call_id,
                    count=len(eg.exceptions)
                )
                for exc in eg.exceptions:
                    logger.error(
                        f"Exception: {type(exc).__name__}: {exc}",
                        call_id=self.call_id,
                        exc_info=exc
                    )
                should_continue = False

        self._running = False
        logger.info("Call ended", call_id=self.call_id)

    async def hangup(self) -> None:
        """Hangup call (send BYE)."""
        self._running = False

        # Build and send BYE
        bye_msg = self.dialog.build_request(
            method=SIPMethod.BYE,
            request_uri=f"sip:{self.dialog.remote_uri}"
        )

        await self.sip.send_message(bye_msg, self.invite.remote_addr)

        logger.info("BYE sent", call_id=self.call_id)

    async def stop(self) -> None:
        """Stop all call tasks."""
        self._running = False

        # Stop components
        if self.rtp_session:
            await self.rtp_session.stop()

        if self.audio_bridge:
            await self.audio_bridge.stop()

        if self.call_session:
            await self.call_session.stop()

        logger.info("Call stopped", call_id=self.call_id)

    async def transfer(self, target_extension: str, pbx_ip: str):
        """Phase 1: Standard Blind Transfer (Triggers the 407 Challenge)."""
        import uuid
        self.last_refer_target = target_extension
        self.pbx_ip = pbx_ip
        
        # Generate a truly unique branch for Phase 1
        self.phase1_branch = f"z9hG4bK-{uuid.uuid4().hex[:16]}"
        
        # Safely extract the remote tag if the dialog object has it
        remote_tag_part = f";tag={self.dialog.remote_tag}" if hasattr(self.dialog, "remote_tag") and self.dialog.remote_tag else ""
        
        refer_packet = (
            f"REFER sip:{self.dialog.remote_uri} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {self.local_ip}:{self.sip.port};branch={self.phase1_branch}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <sip:555@{pbx_ip}>;tag={self.dialog.local_tag}\r\n"
            f"To: <sip:{self.dialog.remote_uri}>{remote_tag_part}\r\n"
            f"Call-ID: {self.call_id}\r\n"
            f"CSeq: 102 REFER\r\n"
            f"Contact: <sip:555@{self.local_ip}:{self.sip.port}>\r\n"
            f"Refer-To: <sip:{target_extension}@{pbx_ip}>\r\n"
            f"Referred-By: <sip:555@{pbx_ip}>\r\n"
            f"Content-Length: 0\r\n\r\n"
        )
        await self.sip.send_message(refer_packet.encode('utf-8'), self.invite.remote_addr)

    async def handle_refer_auth(self, response_msg):
        """Phase 2 of Transfer: Respond to 407 Proxy Authentication Required."""
        from app.config import config
        import hashlib, re, uuid
        import structlog

        # 1. الحماية من الانهيار (Fail-safe Fallbacks)
        if not hasattr(self, 'logger'):
            self.logger = structlog.get_logger().bind(call_id=getattr(self, 'call_id', 'unknown'))
        
        if not hasattr(self, 'cseq'):
            self.cseq = 100  # قيمة افتراضية إذا لم يتم تعريفها مسبقاً

        # 2. استخراج بيانات التحدي
        auth_header = response_msg.headers.get("Proxy-Authenticate", "")
        if not auth_header:
            self.logger.error("No Proxy-Authenticate header found in 407 response")
            return

        realm_match = re.search(r'realm="([^"]+)"', str(auth_header))
        nonce_match = re.search(r'nonce="([^"]+)"', str(auth_header))

        if not realm_match or not nonce_match:
            self.logger.error("Failed to parse realm or nonce from challenge")
            return

        realm = realm_match.group(1)
        nonce = nonce_match.group(1)

        # 3. تنظيف العناوين (Critical for 3CX 481 Fix)
        # سحب العناوين الدقيقة للمكالمة الأصلية لتتطابق مع الـ Dialog
        remote_uri_raw = str(getattr(self.dialog, 'remote_uri', ''))
        local_uri_raw = str(getattr(self.dialog, 'local_uri', f"sip:{config.sip.user}@{config.sip.domain}"))
        
        # إزالة الأقواس <> لتجنب العناوين المشوهة
        clean_remote_uri = re.sub(r'[<>]', '', remote_uri_raw)
        if not clean_remote_uri.startswith("sip:"):
            clean_remote_uri = f"sip:{clean_remote_uri}"

        clean_local_uri = re.sub(r'[<>]', '', local_uri_raw)
        if not clean_local_uri.startswith("sip:"):
            clean_local_uri = f"sip:{clean_local_uri}"

        # 4. حساب التشفير
        username = config.sip.auth_id or config.sip.user
        password = config.sip.password

        ha1 = hashlib.md5(f"{username}:{realm}:{password}".encode('utf-8')).hexdigest()
        ha2 = hashlib.md5(f"REFER:{clean_remote_uri}".encode('utf-8')).hexdigest()
        response_hash = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode('utf-8')).hexdigest()

        # 5. زيادة CSeq بأمان
        self.cseq += 1

        # 6. بناء الحزمة المطابقة لمعايير 3CX
        remote_tag_part = f";tag={self.dialog.remote_tag}" if getattr(self.dialog, "remote_tag", None) else ""
        target_extension = getattr(self, 'last_refer_target', '')
        pbx_ip = getattr(self, 'pbx_ip', config.sip.registrar_ip or config.sip.domain)

        auth_val = f'Digest username="{username}", realm="{realm}", nonce="{nonce}", uri="{clean_remote_uri}", response="{response_hash}", algorithm=MD5'

        refer_packet = (
            f"REFER {clean_remote_uri} SIP/2.0\r\n"
            f"Via: SIP/2.0/UDP {self.local_ip}:{self.sip.port};branch=z9hG4bK-{uuid.uuid4().hex[:8]}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <{clean_local_uri}>;tag={self.dialog.local_tag}\r\n"
            f"To: <{clean_remote_uri}>{remote_tag_part}\r\n"
            f"Call-ID: {self.call_id}\r\n"
            f"CSeq: {self.cseq} REFER\r\n"
            f"Contact: <sip:{config.sip.user}@{self.local_ip}:{self.sip.port}>\r\n"
            f"Proxy-Authorization: {auth_val}\r\n"
            f"Refer-To: <sip:{target_extension}@{pbx_ip}>\r\n"
            f"Referred-By: <{clean_local_uri}>\r\n"
            f"Content-Length: 0\r\n\r\n"
        )

        # 7. الإرسال
        await self.sip.send_message(refer_packet.encode('utf-8'), self.invite.remote_addr)
        self.logger.info(f"Authenticated REFER sent (CSeq: {self.cseq}), waiting for 202 Accepted", 
                         target=target_extension, auth="MD5")