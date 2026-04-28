#!/usr/bin/env python3
"""
重定向测试服务器
用于验证工具的重定向跟踪功能
"""

from flask import Flask, redirect, Response

app = Flask(__name__)

@app.route("/")
def index():
    return redirect("/redirect1", code=301)

@app.route("/redirect1")
def redirect1():
    return redirect("/redirect2", code=302)

@app.route("/redirect2")
def redirect2():
    return redirect("/final", code=307)

@app.route("/final")
def final():
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>重定向最终页面</title>
        <meta charset="UTF-8">
    </head>
    <body>
        <h1>重定向最终页面</h1>
        <p>此站点用于测试重定向跟踪功能</p>
        <p>重定向链: / -> /redirect1 -> /redirect2 -> /final</p>
        <p>此页面配置了部分安全头：</p>
        <ul>
            <li style="color: green;">✓ X-Frame-Options: DENY</li>
            <li style="color: green;">✓ X-Content-Type-Options: nosniff</li>
            <li style="color: red;">✗ 缺少 HSTS</li>
            <li style="color: red;">✗ 缺少 CSP</li>
            <li style="color: red;">✗ 缺少 X-XSS-Protection</li>
            <li style="color: red;">✗ 缺少 Referrer-Policy</li>
            <li style="color: red;">✗ 缺少 Permissions-Policy</li>
        </ul>
    </body>
    </html>
    """
    response = Response(html)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


if __name__ == "__main__":
    print("=" * 60)
    print("重定向测试服务器启动")
    print("=" * 60)
    print(f"端口: 5003")
    print(f"重定向链: / -> /redirect1 (301) -> /redirect2 (302) -> /final (307)")
    print(f"最终页面安全头配置:")
    print(f"  ✓ X-Frame-Options: DENY")
    print(f"  ✓ X-Content-Type-Options: nosniff")
    print(f"  ✗ 缺失其他安全头")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5003, debug=False)
