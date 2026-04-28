#!/usr/bin/env python3
"""
故意缺失多项安全头的测试服务器
用于验证安全响应头检查工具能正确发现缺失项
"""

from flask import Flask, Response

app = Flask(__name__)


@app.route("/")
@app.route("/test")
def index():
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>不安全测试站点</title>
        <meta charset="UTF-8">
    </head>
    <body>
        <h1>不安全测试站点</h1>
        <p>此站点故意缺失多项安全响应头：</p>
        <ul>
            <li style="color: red;">缺失: Strict-Transport-Security (HSTS)</li>
            <li style="color: red;">缺失: X-Frame-Options</li>
            <li style="color: red;">缺失: X-Content-Type-Options</li>
            <li style="color: red;">缺失: Content-Security-Policy (CSP)</li>
            <li style="color: orange;">配置不当: X-XSS-Protection (设置为0，禁用了保护)</li>
            <li style="color: red;">缺失: Referrer-Policy</li>
            <li style="color: red;">缺失: Permissions-Policy</li>
        </ul>
    </body>
    </html>
    """
    response = Response(html)
    response.headers["X-XSS-Protection"] = "0"
    return response


if __name__ == "__main__":
    print("=" * 60)
    print("不安全测试服务器启动")
    print("=" * 60)
    print(f"端口: 5002")
    print(f"安全头配置情况:")
    print(f"  Strict-Transport-Security: 缺失")
    print(f"  X-Frame-Options: 缺失")
    print(f"  X-Content-Type-Options: 缺失")
    print(f"  Content-Security-Policy: 缺失")
    print(f"  X-XSS-Protection: 0 (禁用)")
    print(f"  Referrer-Policy: 缺失")
    print(f"  Permissions-Policy: 缺失")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5002, debug=False)
