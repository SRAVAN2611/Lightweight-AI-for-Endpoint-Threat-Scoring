"""Optional lightweight ML model for risk prediction."""
from __future__ import annotations

from sklearn.linear_model import LogisticRegression


def train_dummy_model() -> LogisticRegression:
    """Train a tiny logistic regression model on sample failed-login data."""
    X = [[0], [1], [2], [3], [4], [5], [8], [10], [12]]
    y = [0, 0, 0, 0, 0, 1, 1, 1, 1]

    model = LogisticRegression(solver="liblinear", random_state=42)
    model.fit(X, y)
    return model


def predict_risk(model: LogisticRegression, failed_logins: int) -> int:
    """Predict risk class for a single failed-login count."""
    prediction = model.predict([[failed_logins]])
    return int(prediction[0])
