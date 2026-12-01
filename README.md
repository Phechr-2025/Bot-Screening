# Telegram AI Moderator — Dashboard Edition

บอทคัดกรองข้อความใน Telegram group/supergroup โดยใช้ AI ผ่าน LiteLLM พร้อมหน้าเว็บ Dashboard สำหรับตั้งค่าระบบ โดย **Telegram Bot Token จะไม่แสดงและไม่สามารถแก้ไขผ่านหน้าเว็บ** ต้องเก็บไว้ใน Environment Variables เท่านั้น

## สิ่งที่จัดการได้จากหน้าเว็บ

- เลือก AI Model ID / LiteLLM provider และ API Base URL
- เพิ่มหรือเปลี่ยน AI Provider API Key ผ่านหน้าเว็บ (บันทึกแบบเข้ารหัส)
- เพิ่ม แก้ไข หรือลบหมวดหมู่ พร้อมคำอธิบายและตัวอย่างข้อความ
- ปรับความเข้มงวด 1–5 และ Confidence threshold ก่อนลบ
- กำหนด Custom Instructions ให้ AI ทำตามเงื่อนไขของกลุ่ม
- เปิด/ปิด Dry Run, Fail Closed, การตรวจข้อความ และ Caption
- ตั้ง Whitelist ด้วย Telegram User ID และ Username
- ตั้งยกเว้น Admin และจำกัด Allowed Chat IDs
- ปรับ Timeout, Concurrent Checks และ Maximum Characters
- ทดสอบการเชื่อมต่อ AI จากหน้า Dashboard
- การเปลี่ยนแปลงจะมีผลกับข้อความใหม่ทันที ไม่ต้อง Deploy ใหม่

## ข้อกำหนดด้านความปลอดภัย

1. `TELEGRAM_BOT_TOKEN` ไม่อยู่ในหน้าเว็บ ไม่อยู่ใน API response และไม่ถูกบันทึกลง config ที่ Dashboard จัดการ
2. Dashboard ต้องมี `DASHBOARD_PASSWORD` ความยาวอย่างน้อย 12 ตัวอักษร
3. AI API Key ที่บันทึกผ่านหน้าเว็บจะเข้ารหัสด้วย Fernet โดยใช้ key ที่ derive จาก `DASHBOARD_PASSWORD` ก่อนบันทึกลง `secrets.enc`
4. ค่าที่ตั้งผ่าน Dashboard ถูกเก็บใน `DATA_DIR/config.json` และ `DATA_DIR/secrets.enc` ควรใช้ Persistent Volume เพื่อไม่ให้ค่าหายเมื่อ Deploy ใหม่
5. หากเปลี่ยน `DASHBOARD_PASSWORD` ข้อมูล AI API Key ที่เข้ารหัสด้วยรหัสผ่านเดิมจะถอดรหัสไม่ได้ ให้ใส่ AI API Key ใหม่หลังเปลี่ยนรหัสผ่าน
6. ใช้ HTTPS ใน Production และตั้งรหัสผ่าน Dashboard ที่คาดเดายาก ห้ามแชร์ URL พร้อมรหัสผ่านให้ผู้อื่น

## ติดตั้งและรันในเครื่อง

ต้องใช้ Python 3.11 ขึ้นไป

```bash
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.venv\\Scripts\\Activate.ps1

pip install -r requirements.txt
cp .env.example .env
```

แก้ `.env` อย่างน้อย 2 ค่า:

```env
TELEGRAM_BOT_TOKEN=ใส่_TOKEN_จาก_BotFather
DASHBOARD_PASSWORD=ตั้งรหัสผ่านที่คาดเดายากอย่างน้อย12ตัวอักษร
PORT=8080
DATA_DIR=./data
```

จากนั้นรัน:

```bash
python main.py
```

เปิด Dashboard ที่ `http://localhost:8080` แล้วเข้าสู่ระบบด้วย `DASHBOARD_PASSWORD`

## Deploy บน Railway

1. อัปโหลดโปรเจกต์นี้ไปยัง GitHub Repository ของคุณ
2. สร้าง Project บน Railway แล้ว Deploy จาก Repository
3. เพิ่ม Variables ต่อไปนี้ใน Railway:

| Variable | ค่า |
|---|---|
| `TELEGRAM_BOT_TOKEN` | Token จาก `@BotFather` |
| `DASHBOARD_PASSWORD` | รหัสผ่าน Dashboard อย่างน้อย 12 ตัวอักษร |
| `PORT` | โดยทั่วไป Railway กำหนดให้เอง ไม่จำเป็นต้องใส่ |
| `DATA_DIR` | `/data` |
| `LOG_LEVEL` | `INFO` |

4. เพิ่ม **Volume** ใน Railway และกำหนด Mount Path เป็น `/data` เพื่อให้ไฟล์ config และ API Key ที่เข้ารหัสคงอยู่หลัง Deploy ใหม่
5. Deploy แล้วเปิด Domain ที่ Railway สร้างให้
6. เข้าหน้า Dashboard และกำหนด AI Model / API Key ผ่านหน้าเว็บ
7. เพิ่มบอทเข้า Telegram Group ตั้งเป็น Admin และให้สิทธิ์ Delete Messages

> หากไม่สร้าง Volume แล้วใช้ filesystem ชั่วคราวของ Container การตั้งค่าที่บันทึกผ่าน Dashboard อาจหายเมื่อมีการ Deploy หรือสร้าง Container ใหม่

## ตั้งค่าโมเดล AI

ระบุ LiteLLM Model ID ตามรูปแบบ `provider/model-name` ในหน้า AI & โมเดล เช่น:

```text
openai/gpt-4o-mini
anthropic/claude-3-5-sonnet-latest
gemini/gemini-2.5-flash
openrouter/provider/model
groq/model-name
deepseek/deepseek-chat
mistral/model-name
xai/model-name
```

ชื่อโมเดลและ provider ที่ใช้งานได้ขึ้นกับ LiteLLM รุ่นที่ติดตั้งและสิทธิ์ของบัญชีผู้ให้บริการ โปรดตรวจสอบ Model ID ล่าสุดจากคู่มือ LiteLLM และผู้ให้บริการ AI

กรณีใช้ LiteLLM Proxy หรือ OpenAI-compatible endpoint ให้ใส่ `API Base URL` ใน Dashboard ด้วย

อีกทางเลือกคือกำหนด Provider API Key ผ่าน Environment Variables ของ Railway เช่น `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY` หรือ `GROQ_API_KEY` ได้เช่นกัน โดยไม่ต้องใส่ Key ในหน้าเว็บ

## การตั้งค่า Telegram

1. สร้างบอทผ่าน `@BotFather` แล้วตั้ง `TELEGRAM_BOT_TOKEN` ใน Environment Variables
2. เพิ่มบอทเข้า Group/Supergroup
3. แต่งตั้งบอทเป็น Admin และเปิดสิทธิ์ Delete Messages
4. เพื่อให้บอทเห็นข้อความทั้งหมด ให้ปิด Privacy Mode ผ่าน `@BotFather` (`/setprivacy` → เลือกบอท → `Disable`) หรือใช้การตั้งค่า Admin ตามพฤติกรรมของ Telegram
5. หากเปลี่ยน Privacy Mode ให้ถอดบอทออกจากกลุ่มแล้วเพิ่มกลับเข้าไปใหม่

## วิธีใช้ Dashboard

1. เข้าเว็บและกรอกรหัส `DASHBOARD_PASSWORD`
2. ไปที่ **AI & โมเดล** เลือก Provider/Model ID และใส่ AI API Key
3. ไปที่ **นโยบายคัดกรอง** เพิ่มหรือลบหมวดหมู่ ปรับ Strictness, Confidence และ Custom Instructions
4. ไปที่ **ข้อยกเว้นผู้ใช้/กลุ่ม** ใส่ User ID, Username และ Chat ID ที่ต้องการ
5. ไปที่ **ขั้นสูง** ปรับ Timeout และ Concurrent Checks ตามปริมาณข้อความ
6. กด **บันทึกการตั้งค่า** การเปลี่ยนแปลงจะมีผลกับข้อความใหม่ทันที
7. กด **ทดสอบ AI** เพื่อตรวจว่าโมเดลและ API Key ใช้งานได้
8. เริ่มด้วย Dry Run และดูผลใน Railway Logs ก่อนเปลี่ยนเป็นลบจริง

## ข้อจำกัดและคำแนะนำ

- รุ่นนี้ตรวจข้อความและ Caption เท่านั้น ยังไม่ได้อ่านข้อความที่อยู่ภายในรูปภาพ เสียง วิดีโอ หรือเอกสารที่ไม่มี Caption
- AI ต้องตอบกลับก่อนจึงจะตัดสินใจลบได้ จึงไม่มีการรับประกันความเร็วระดับทันที
- หาก AI timeout หรือ API ล่ม ระบบจะไม่ลบข้อความโดยปริยาย (`Fail Closed` ปิดเป็นค่าเริ่มต้น)
- การทดสอบ AI ส่งคำขอไปยัง Provider จริงและอาจมีค่าใช้จ่ายเล็กน้อย
- `Fail Closed` เมื่อเปิดร่วมกับการลบจริงมีความเสี่ยงสูง เพราะอาจลบข้อความเมื่อ AI ขัดข้อง แนะนำให้ปิดไว้
- ค่า Concurrent ที่สูงขึ้นอาจเพิ่มค่า API และทำให้ชน Rate Limit ของ Provider
- ควรแจ้งสมาชิกกลุ่มให้ทราบว่าข้อความจะถูกส่งไปวิเคราะห์กับผู้ให้บริการ AI ที่เลือก และตรวจสอบนโยบายข้อมูลของ Provider ก่อนใช้งาน
