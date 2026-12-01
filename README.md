# Telegram AI Moderator — Web Control Center

Telegram group moderation bot using AI through LiteLLM, with a web Dashboard for application settings. The Telegram Bot Token can be entered in **ระบบและความปลอดภัย → ตั้งค่า Telegram Bot Token**; the server verifies it with Telegram, then encrypts it in `DATA_DIR/secrets.enc`. The raw token is never returned by the Dashboard API or shown after saving. `TELEGRAM_BOT_TOKEN` in server Environment Variables remains an optional fallback.

## What can be managed on the website

- AI provider/model: LiteLLM Model ID, API Base URL and encrypted AI Provider API Key.
- Moderation categories: add, edit, remove and individually enable/disable categories; each has a description and examples.
- AI policy: strictness level, confidence threshold and custom system instructions.
- Moderation behavior: pause/resume moderation, Dry Run, Fail Closed, inspect text and captions.
- User exceptions: excluded Telegram User IDs, usernames and group administrators.
- Telegram groups: list groups observed by the bot and choose which Chat IDs to moderate, or allow every group.
- Performance: AI timeout, concurrent checks and maximum analyzed characters.
- Diagnostics: test the AI connection, check Telegram runtime status and inspect moderation history.
- Security: create the Dashboard username and password during first-time setup and change the password later from the website.

## Quick deploy on Railway

1. Upload this project to a GitHub repository and deploy it on Railway using the Dockerfile.
2. Add a Railway **Volume** and set its Mount Path to `/data`. The Dockerfile already sets `DATA_DIR=/data`.
3. Railway provides `PORT` automatically. The Dockerfile sets `DATA_DIR=/data`. You do not need to set the Telegram Token in Railway Variables unless you prefer using an environment variable as a fallback.

4. Deploy and open the Railway public domain. On a fresh `/data` Volume, create a username and Dashboard password on the setup page. If the Volume already has an account, sign in with its username and password.
5. Open **ระบบและความปลอดภัย → ตั้งค่า Telegram Bot Token**. Paste the token from `@BotFather` and click **บันทึกและเชื่อมต่อ Telegram**. The server verifies the token before replacing the saved one.
6. Open **AI & โมเดล**. Select a provider/model and enter the provider API Key. Press **บันทึกการตั้งค่า**, then **ทดสอบการเชื่อมต่อ AI**.
7. Add the bot to the target Telegram group, make it an administrator and grant **Delete Messages**. Disable Privacy Mode via `@BotFather` (`/setprivacy` → select bot → `Disable`) if needed so it can receive all group messages. Re-add the bot after changing Privacy Mode.
8. Use **กลุ่ม Telegram** after the bot has observed a group message. Choose the groups to moderate, or select all groups.
9. Keep **Dry Run** enabled first. Check **ประวัติการตรวจ** and Railway logs. Turn Dry Run off only after confirming the policy works correctly.

## First-run security and persistent data

- Create the Dashboard username and password on `/setup` when the Volume has no account. The first person to open setup can create the account, so keep the service private until setup is complete. When `auth.json` already exists in `/data`, the app sends visitors to login and requires both username and password.
- หากมีชื่อผู้ใช้และรหัสผ่านใน Volume แล้ว ระบบจะแสดงหน้าเข้าสู่ระบบ แนะนำให้ Mount Railway Volume ที่ **/data** เพื่อเก็บข้อมูลไว้หลัง Deploy
- Older Volumes that contain a password but no username can sign in once with username `admin` (or `DASHBOARD_USERNAME`, if set) and the existing password; the app then saves the username in `auth.json`.
- Dashboard password can be changed later from **ระบบและความปลอดภัย**. Changing it invalidates existing login sessions.
- AI API Keys and the Telegram Bot Token entered through the Dashboard are encrypted using a random persistent key saved in `DATA_DIR/master.key`; the key and plaintext credentials are never returned to the browser.
- The Dashboard-entered Telegram Bot Token takes precedence over the optional `TELEGRAM_BOT_TOKEN` environment variable. Removing the Dashboard token falls back to the environment variable, if present.
- Saving a new Telegram token verifies it with Telegram and then starts/restarts bot polling immediately, without redeploying.
- General settings are in `DATA_DIR/config.json`; known groups in `DATA_DIR/known_chats.json`; audit history in `DATA_DIR/moderation_audit.jsonl`.
- A Railway Volume mounted at `/data` is strongly recommended. Without persistent storage, password, encrypted API Key, groups and history may be lost when the container is replaced.
- If a legacy version used an AI key encrypted with the old `DASHBOARD_PASSWORD` derivation, keep that old variable during the first migration/redeploy so the app can decrypt and migrate it. Otherwise, enter the AI API Key again in the Dashboard.
- Telegram Bot Token is not exposed through page source or any Dashboard API response. The status page reports only whether it is configured and whether the source is the Dashboard or an environment variable.

## Local development

Requires Python 3.11+.

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
```

The website starts even when no Telegram Token is configured. Open `http://localhost:8080`, create the Dashboard username and password, then enter the Telegram Token under **ระบบและความปลอดภัย**. Alternatively, set `TELEGRAM_BOT_TOKEN` in `.env` as a fallback.

Run:

```bash
python main.py
```

## AI model examples

Use a LiteLLM model identifier in `provider/model` format. Examples (availability and exact model IDs depend on each provider account and current LiteLLM support):

```text
openai/gpt-4o-mini
anthropic/claude-3-5-sonnet-latest
gemini/gemini-2.5-flash
openrouter/provider/model
groq/model-name
deepseek/deepseek-chat
mistral/model-name
xai/model-name
azure/deployment-name
bedrock/provider.model-id
ollama/model-name
```

If the provider uses an OpenAI-compatible endpoint or a LiteLLM Proxy, enter its API Base URL in the AI page. The AI API Key is stored encrypted and never sent back to the browser.

## What the Dashboard records

Audit events include timestamp, group and message identifiers, sender ID/username, matched category, confidence, action and short reason. The bot deliberately does **not** store the original message body. The log file is size-limited and can also be cleared from the website.

## Current scope and limitations

- Currently analyzes Telegram text messages and captions only. It does not perform OCR on images or extract content from voice notes, video, or documents without captions.
- Telegram Bot API permissions and group Privacy Mode determine what messages the bot can receive and delete.
- AI analysis requires a live provider API call, so response time depends on the provider, network and rate limits; instant deletion cannot be guaranteed.
- AI API usage may incur provider charges. Subscription access to ChatGPT does not automatically include OpenAI API credit.
- If AI fails, the default behavior is Fail Open: leave the message untouched. Fail Closed can be enabled, but is deliberately warned because it may delete messages when AI is unavailable.
- The Dashboard is protected by a username and password; use HTTPS and a strong password.
