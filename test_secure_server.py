#!/usr/bin/env python3
"""
配置完备安全头的测试服务器
用于验证安全响应头检查工具的正确性
"""

from flask import Flask, Response

app = Flask(__name__)

SECURE_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'",
    "X-XSS-Protection": "1; mode=block",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


@app.after_request
def add_secure_headers(response: Response) -> Response:
    for header, value in SECURE_HEADERS.items():
        response.headers[header] = value
    return response


@app.route("/")
@app.route("/test")
def index():
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>安全测试站点</title>
        <meta charset="UTF-8">
    </head>
    <body>
        <h1>安全测试站点</h1>
        <p>此站点配置了完备的安全响应头：</p>
        <ul>
            <li>Strict-Transport-Security (HSTS)</li>
            <li>X-Frame-Options</li>
            <li>X-Content-Type-Options</li>
            <li>Content-Security-Policy (CSP)</li>
            <li>X-XSS-Protection</li>
            <li>Referrer-Policy</li>
            <li>Permissions-Policy</li>
        </ul>
    </body>
    </html>
    """
    return html


if __name__ == "__main__":
    print("=" * 60)
    print("安全测试服务器启动")
    print("=" * 60)
    print(f"端口: 5001")
    print(f"安全头配置:")
    for header, value in SECURE_HEADERS.items():
        print(f"  {header}: {value}")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5001, debug=False)
