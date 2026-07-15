# SIP-to-AI Bridge 🌉🤖

A production-ready, highly concurrent bridge connecting standard SIP PBX systems (like 3CX) to advanced Realtime AI Voice Agents (OpenAI, Deepgram, Gemini Live, and Grok). 

This system acts as a bidirectional audio and protocol translation layer, enabling AI models to answer standard phone calls, process voice in real-time, and execute SIP commands such as Call Transfers.

## 🌟 Key Features

* **Real-time Voice Streaming**: Direct PCM16 audio bridging between SIP (RTP) and AI WebSockets.
* **Multi-Vendor AI Support**: 
  * OpenAI Realtime API (`gpt-4o-realtime-preview`)
  * Deepgram Voice Agent (`nova-2` & `aura`)
  * Gemini Live API (`gemini-3.1-flash-live-preview`)
  * xAI Grok Voice
* **Advanced SIP Telephony**:
  * PBX Registration & Authentication (MD5 Digest).
  * Blind Call Transfers (SIP `REFER` handling with `407 Proxy Authentication`).
  * Graceful handling of `OPTIONS` pings and `CANCEL` requests.
* **Production Grade & Secure**: 
  * Pure `asyncio` architecture for high concurrency.
  * Robust state management (Race-condition safe).
  * IP Whitelisting and concurrent call limiting.
  * Graceful shutdown mechanism to prevent resource/RTP port leaks.
* **Containerized**: Fully Dockerized with `host` network routing for seamless RTP UDP traffic.

## 📋 Prerequisites

* Docker & Docker Compose (for production deployment).
* Python 3.11+ (for local development).
* A SIP PBX environment (e.g., 3CX) with a dedicated extension.
* API Keys for your preferred AI vendor.

## ⚙️ Configuration

Create a `.env` file in the root directory based on the following template. **Never commit your `.env` file to version control.**

```env
# AI Vendor Selection (openai, deepgram, gemini, grok)
AI_VENDOR=gemini
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.1-flash-live-preview
GEMINI_VOICE=Puck

# Prompt Configuration
AGENT_PROMPT_FILE=agent_prompt.yaml

# SIP Bridge Configuration
SIP_DOMAIN=172.16.240.80
SIP_TRANSPORT_TYPE=udp
SIP_PORT=6060

# PBX / 3CX Extension Credentials
SIP_REGISTER_ENABLED=true
SIP_REGISTRAR=your.pbx.fqdn
SIP_REGISTRAR_IP=172.16.240.253
SIP_USER=555
SIP_AUTH_ID=your_auth_id
SIP_PASSWORD=your_secure_password