# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Точка входа Vercel Python Serverless для маршрутов /api/*."""
from http.server import BaseHTTPRequestHandler
from blinkshield.server import BlinkShieldHandler


class handler(BlinkShieldHandler, BaseHTTPRequestHandler):
    """Явное объявление класса handler для AST-инспектора Vercel Python."""
