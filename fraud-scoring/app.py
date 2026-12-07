"""Ledgerstone Bank fraud scoring service (demo).

Scores a payment with a few transparent rules. The point of this service in the
demo is its supply chain, not its model.
"""

from flask import Flask, jsonify, request

app = Flask(__name__)

HIGH_RISK_RAILS = {"wire_international"}
VELOCITY_LIMIT = 25_000


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/v1/score")
def score():
    p = request.get_json(force=True)
    amount = float(p.get("amount", 0))
    reasons = []
    risk = 0.05
    if p.get("rail") in HIGH_RISK_RAILS:
        risk += 0.35
        reasons.append("international wire")
    if amount > VELOCITY_LIMIT:
        risk += 0.30
        reasons.append("amount above daily velocity limit")
    if p.get("newPayee"):
        risk += 0.20
        reasons.append("first payment to this payee")
    risk = min(risk, 0.99)
    decision = "review" if risk >= 0.5 else "allow"
    return jsonify(risk=round(risk, 2), decision=decision, reasons=reasons)
