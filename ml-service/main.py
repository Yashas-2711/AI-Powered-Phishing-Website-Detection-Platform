"""
PhishGuard ML Microservice
FastAPI service for AI-based phishing URL classification
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import numpy as np
import joblib
import os
import logging
from train_model import train_model, extract_features_from_dict

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Global model variables
model = None
scaler = None
MODEL_PATH = "phishing_model.pkl"
SCALER_PATH = "scaler.pkl"


def load_or_train_model():
    """Load existing model or train a new one"""
    global model, scaler
    if os.path.exists(MODEL_PATH) and os.path.exists(SCALER_PATH):
        logger.info("Loading existing model...")
        model = joblib.load(MODEL_PATH)
        scaler = joblib.load(SCALER_PATH)
        logger.info("Model loaded successfully.")
    else:
        logger.info("No existing model found. Training new model...")
        model, scaler = train_model()
        joblib.dump(model, MODEL_PATH)
        joblib.dump(scaler, SCALER_PATH)
        logger.info("Model trained and saved.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup/shutdown logic using modern FastAPI lifespan"""
    load_or_train_model()
    yield


app = FastAPI(
    title="PhishGuard ML Service",
    description="AI-powered phishing URL detection microservice",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class FeatureInput(BaseModel):
    url_length: int
    has_at_symbol: int
    has_double_slash: int
    num_subdomains: int
    domain_age_days: int
    has_https: int
    redirect_count: int
    has_ip_address: int
    url_entropy: float
    num_dots: int
    has_hyphen: int
    has_suspicious_tld: int
    num_digits: int
    path_length: int
    has_port: int


class PredictionResponse(BaseModel):
    classification: str          # "safe", "suspicious", "phishing"
    risk_score: float            # 0.0 - 100.0
    probability_safe: float
    probability_suspicious: float
    probability_phishing: float
    confidence: float
    features_used: dict


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "model_loaded": model is not None,
        "service": "PhishGuard ML Service v1.0"
    }


@app.post("/predict", response_model=PredictionResponse)
async def predict(features: FeatureInput):
    """
    Predict whether a URL is safe, suspicious, or phishing
    based on extracted features.
    """
    global model, scaler

    if model is None or scaler is None:
        raise HTTPException(status_code=503, detail="Model not loaded. Please retry.")

    try:
        feature_dict = features.model_dump()
        feature_array = extract_features_from_dict(feature_dict)
        feature_scaled = scaler.transform([feature_array])

        # Get prediction probabilities
        probabilities = model.predict_proba(feature_scaled)[0]
        prediction_idx = np.argmax(probabilities)

        # Classes: 0=safe, 1=suspicious, 2=phishing
        classes = ["safe", "suspicious", "phishing"]
        classification = classes[prediction_idx]

        # Risk score: weighted combination
        risk_score = (probabilities[1] * 40 + probabilities[2] * 100)
        risk_score = min(100.0, float(risk_score))

        confidence = float(probabilities[prediction_idx] * 100)

        return PredictionResponse(
            classification=classification,
            risk_score=round(risk_score, 2),
            probability_safe=round(float(probabilities[0]) * 100, 2),
            probability_suspicious=round(float(probabilities[1]) * 100, 2),
            probability_phishing=round(float(probabilities[2]) * 100, 2),
            confidence=round(confidence, 2),
            features_used=feature_dict
        )

    except Exception as e:
        logger.error(f"Prediction error: {e}")
        raise HTTPException(status_code=500, detail=f"Prediction failed: {str(e)}")


@app.post("/retrain")
async def retrain():
    """Retrain the model with updated dataset"""
    global model, scaler
    try:
        model, scaler = train_model()
        joblib.dump(model, MODEL_PATH)
        joblib.dump(scaler, SCALER_PATH)
        return {"status": "success", "message": "Model retrained successfully"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Training failed: {str(e)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
