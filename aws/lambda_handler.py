"""AWS Lambda entrypoint for Satark using Mangum."""

from mangum import Mangum

from backend.app import app

handler = Mangum(app)
