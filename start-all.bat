@echo off
echo ================================================
echo  PhishGuard - AI Phishing Detection Platform
echo ================================================
echo.
echo Starting all services...
echo.

REM Start ML Service
echo [1/3] Starting ML Service (Python FastAPI) on port 8000...
start "PhishGuard ML Service" cmd /k "cd ml-service && venv\Scripts\activate && uvicorn main:app --host 0.0.0.0 --port 8000 --reload"

REM Wait 5 seconds for ML service to initialize
timeout /t 5 /nobreak >nul

REM Start Backend
echo [2/3] Starting Backend (Node.js Express) on port 5000...
start "PhishGuard Backend" cmd /k "cd server && npm run dev"

REM Wait 3 seconds
timeout /t 3 /nobreak >nul

REM Start Frontend
echo [3/3] Starting Frontend (Next.js) on port 3000...
start "PhishGuard Frontend" cmd /k "cd client && npm run dev"

echo.
echo ================================================
echo  All services starting!
echo  Frontend:   http://localhost:3000
echo  Backend:    http://localhost:5000/api/health
echo  ML Service: http://localhost:8000/docs
echo ================================================
echo.
pause
