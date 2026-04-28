# 🛡️ PhishGuard — AI-Powered Phishing Website Detection Platform

A full-stack, production-ready phishing detection platform powered by Machine Learning, real-time threat intelligence, and multi-layer URL analysis.

---

## 🏗️ Architecture

```
AI-Powered Phishing Website Detection Platform/
├── client/          # Next.js 15 frontend (App Router + TailwindCSS)
├── server/          # Node.js + Express backend API
├── ml-service/      # Python FastAPI + Scikit-learn ML microservice
└── docker-compose.yml
```

### Tech Stack

| Layer        | Technology                              |
|--------------|-----------------------------------------|
| Frontend     | Next.js 15, React 19, TailwindCSS v3   |
| Backend      | Node.js, Express.js, Helmet, Rate Limit |
| ML Service   | Python, FastAPI, Scikit-learn           |
| Database     | MongoDB + Mongoose                      |
| Scraping     | Cheerio (HTML), Puppeteer (screenshots) |
| Security     | Helmet, CORS, XSS prevention, Rate limiting |

---

## 🚀 Quick Start (Local Development)

### Prerequisites

- **Node.js** ≥ 18
- **Python** ≥ 3.9
- **MongoDB** running locally (`mongodb://localhost:27017`)
- **npm** or **yarn**

---

### 1. ML Microservice (Python FastAPI)

```bash
cd ml-service

# Create virtual environment
python -m venv venv

# Activate (Windows)
venv\Scripts\activate

# Activate (Mac/Linux)
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Train the model (first time only)
python train_model.py

# Start the service
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

✅ ML service running at: `http://localhost:8000`  
📖 API docs at: `http://localhost:8000/docs`

---

### 2. Backend Server (Node.js Express)

```bash
cd server

# Install dependencies (already done if node_modules exists)
npm install

# Configure environment
copy .env.example .env   # Windows
# cp .env.example .env   # Mac/Linux

# Edit .env and add your API keys (optional)

# Start in development mode
npm run dev
```

✅ Backend running at: `http://localhost:5000`  
🏥 Health check: `http://localhost:5000/api/health`

---

### 3. Frontend (Next.js)

```bash
cd client

# Install dependencies (already done if node_modules exists)
npm install

# Start development server
npm run dev
```

✅ Frontend running at: `http://localhost:3000`

---

## 🐳 Docker (All Services at Once)

```bash
# From the root directory
docker-compose up --build

# Stop
docker-compose down
```

Services:
- Frontend:   `http://localhost:3000`
- Backend:    `http://localhost:5000`
- ML Service: `http://localhost:8000`
- MongoDB:    `mongodb://localhost:27017`

---

## 🔌 API Reference

### POST `/api/analyze-url`
Analyze a URL for phishing indicators.

**Request:**
```json
{ "url": "https://suspicious-site.com" }
```

**Response:**
```json
{
  "success": true,
  "url": "https://suspicious-site.com",
  "domain": "suspicious-site.com",
  "result": {
    "classification": "phishing",
    "riskScore": 87,
    "confidence": 92.3,
    "flags": ["Typosquatting detected", "External form action", "No valid SSL"]
  },
  "mlPrediction": { ... },
  "sslInfo": { ... },
  "domainAnalysis": { ... },
  "htmlAnalysis": { ... },
  "threatIntelligence": { ... }
}
```

### GET `/api/history`
Get past analysis records.

**Query params:** `status`, `page`, `limit`, `search`

### GET `/api/health`
Service health check.

---

## 🤖 ML Model

### Features Used (15 total)

| Feature               | Description                          |
|-----------------------|--------------------------------------|
| `url_length`          | Total URL character count            |
| `has_at_symbol`       | @ symbol in URL (phishing indicator) |
| `has_double_slash`    | Double slash after protocol          |
| `num_subdomains`      | Number of subdomains                 |
| `domain_age_days`     | Domain age (from DNS/WHOIS)          |
| `has_https`           | HTTPS protocol present               |
| `redirect_count`      | Number of HTTP redirects             |
| `has_ip_address`      | IP address used instead of domain    |
| `url_entropy`         | Shannon entropy of URL string        |
| `num_dots`            | Number of dots in URL                |
| `has_hyphen`          | Hyphens in domain name               |
| `has_suspicious_tld`  | .tk, .ml, .xyz, etc.                 |
| `num_digits`          | Digit count in URL                   |
| `path_length`         | URL path length                      |
| `has_port`            | Non-standard port specified          |

### Training Dataset

- **6,000 synthetic samples** (2,000 per class)
- Classes: `safe (0)`, `suspicious (1)`, `phishing (2)`
- Algorithm: Random Forest (150 estimators, depth 12)
- Saved as `ml-service/dataset.csv`

---

## 🔐 Security Features

- **Helmet.js** — HTTP security headers
- **CORS** — Strict origin policy
- **Rate Limiting** — 100 req/15 min per IP
- **Input Sanitization** — XSS prevention, URL validation
- **Input Length Limits** — JSON body capped at 10KB
- **Error handling** — No stack traces in production

---

## 🌐 Environment Variables

### Server (`server/.env`)
```env
PORT=5000
NODE_ENV=development
CLIENT_URL=http://localhost:3000
MONGODB_URI=mongodb://localhost:27017/phishguard
ML_SERVICE_URL=http://localhost:8000
GOOGLE_SAFE_BROWSING_API_KEY=   # optional
VIRUSTOTAL_API_KEY=              # optional
```

### Client (`client/.env.local`)
```env
NEXT_PUBLIC_API_URL=http://localhost:5000/api
```

---

## 📡 External API Integration

### Google Safe Browsing
1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Enable **Safe Browsing API**
3. Create API key → add to `GOOGLE_SAFE_BROWSING_API_KEY`

### VirusTotal
1. Sign up at [virustotal.com](https://www.virustotal.com)
2. Get free API key → add to `VIRUSTOTAL_API_KEY`

> APIs are **optional**. Platform works fully without them.

---

## 🚢 Deployment

### Frontend → Vercel
```bash
cd client
npx vercel --prod
# Set NEXT_PUBLIC_API_URL to your backend URL
```

### Backend → Render
1. Create new Web Service pointing to `/server`
2. Build command: `npm install`
3. Start command: `node index.js`
4. Add environment variables in Render dashboard

### ML Service → Render / Railway
1. Point to `/ml-service`
2. Build: `pip install -r requirements.txt && python train_model.py`
3. Start: `uvicorn main:app --host 0.0.0.0 --port 8000`

---

## 📁 Project Structure

```
client/
├── app/
│   ├── layout.tsx          # Root layout + metadata
│   ├── page.tsx            # Homepage
│   └── globals.css         # Design system
├── components/
│   ├── Navbar.tsx          # Navigation
│   ├── UrlInput.tsx        # URL scanner input
│   ├── LoadingState.tsx    # Animated loading
│   ├── RiskGauge.tsx       # SVG risk gauge
│   ├── ResultsCard.tsx     # Full results display
│   └── HistoryPanel.tsx    # History dashboard
└── lib/
    ├── api.ts              # API client + types
    └── utils.ts            # Helpers

server/
├── index.js                # Express server
├── models/
│   └── Analysis.js         # MongoDB schema
├── routes/
│   ├── analyze.js          # POST /analyze-url
│   └── history.js          # GET /history
└── utils/
    ├── featureExtractor.js # URL feature extraction
    ├── htmlAnalyzer.js     # HTML scraping + brand detection
    └── validator.js        # Input sanitization

ml-service/
├── main.py                 # FastAPI app
├── train_model.py          # Model training + dataset
├── requirements.txt
└── Dockerfile
```

---

## ⚠️ Disclaimer

PhishGuard is built for **security research and educational purposes**. Do not use it to scan URLs without authorization. ML models may produce false positives/negatives — always verify results manually before making security decisions.

---

Made with ❤️ by PhishGuard
