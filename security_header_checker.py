#!/usr/bin/env python3
"""
安全响应头检查工具
检查Web应用的CSP、HSTS、X-Frame-Options等安全响应头配置
"""

import argparse
import csv
import json
import re
import ssl
import sys
import time
from datetime import datetime
from http.client import HTTPSConnection, HTTPConnection
from typing import Dict, List, Tuple, Any, Optional
from urllib.parse import urlparse


class SecurityHeaderChecker:
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {
            "name": "HSTS",
            "description": "强制浏览器使用HTTPS连接",
            "risk_level": "high",
            "required": True,
            "validator": "validate_hsts",
        },
        "X-Frame-Options": {
            "name": "X-Frame-Options",
            "description": "防止点击劫持攻击",
            "risk_level": "high",
            "required": True,
            "validator": "validate_x_frame_options",
        },
        "X-Content-Type-Options": {
            "name": "X-Content-Type-Options",
            "description": "防止MIME类型嗅探",
            "risk_level": "medium",
            "required": True,
            "validator": "validate_x_content_type_options",
        },
        "Content-Security-Policy": {
            "name": "CSP",
            "description": "内容安全策略，防止XSS和数据注入",
            "risk_level": "high",
            "required": True,
            "validator": "validate_csp",
        },
        "X-XSS-Protection": {
            "name": "X-XSS-Protection",
            "description": "启用浏览器XSS过滤器",
            "risk_level": "low",
            "required": False,
            "validator": "validate_x_xss_protection",
        },
        "Referrer-Policy": {
            "name": "Referrer-Policy",
            "description": "控制Referer头信息",
            "risk_level": "low",
            "required": False,
            "validator": "validate_referrer_policy",
        },
        "Permissions-Policy": {
            "name": "Permissions-Policy",
            "description": "控制浏览器API和特性的使用",
            "risk_level": "low",
            "required": False,
            "validator": "validate_permissions_policy",
        },
    }

    RISK_COLORS = {
        "high": "\033[91m",
        "medium": "\033[93m",
        "low": "\033[94m",
        "info": "\033[92m",
        "reset": "\033[0m",
    }

    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self.results: List[Dict[str, Any]] = []

    def validate_hsts(self, value: str) -> Tuple[bool, str]:
        if not value or not value.strip():
            return False, "HSTS值为空"
        
        value_lower = value.lower().strip()
        
        max_age_match = re.search(r"max-age\s*=\s*(\d+)", value_lower)
        if not max_age_match:
            return False, "缺少max-age指令"
        
        max_age = int(max_age_match.group(1))
        
        issues = []
        if max_age < 31536000:
            issues.append(f"max-age={max_age}秒（建议至少31536000秒/1年）")
        
        if "includesubdomains" not in value_lower:
            issues.append("建议添加includeSubDomains指令")
        
        if "preload" not in value_lower:
            issues.append("建议添加preload指令以支持HSTS预加载")
        
        if issues:
            return True, f"配置可优化: {'; '.join(issues)}"
        
        return True, "配置合理"

    def validate_x_frame_options(self, value: str) -> Tuple[bool, str]:
        if not value or not value.strip():
            return False, "X-Frame-Options值为空"
        
        value_upper = value.strip().upper()
        
        valid_values = ["DENY", "SAMEORIGIN"]
        if value_upper not in valid_values and not value_upper.startswith("ALLOW-FROM"):
            return False, f"无效值: {value}（有效值: DENY, SAMEORIGIN, ALLOW-FROM）"
        
        if value_upper.startswith("ALLOW-FROM"):
            return True, "使用ALLOW-FROM（注意：部分浏览器已弃用此选项，建议使用CSP的frame-ancestors指令）"
        
        return True, "配置合理"

    def validate_x_content_type_options(self, value: str) -> Tuple[bool, str]:
        if not value or not value.strip():
            return False, "X-Content-Type-Options值为空"
        
        value_lower = value.strip().lower()
        
        if value_lower != "nosniff":
            return False, f"无效值: {value}（有效值: nosniff）"
        
        return True, "配置合理"

    def validate_csp(self, value: str) -> Tuple[bool, str]:
        if not value or not value.strip():
            return False, "CSP值为空"
        
        directives = [d.strip() for d in value.split(";") if d.strip()]
        
        issues = []
        has_default_src = False
        has_script_src = False
        
        for directive in directives:
            parts = directive.split()
            if not parts:
                continue
            
            name = parts[0].lower()
            
            if name == "default-src":
                has_default_src = True
                sources = parts[1:] if len(parts) > 1 else []
                
                unsafe_sources = ["'unsafe-inline'", "'unsafe-eval'", "*", "data:", "blob:"]
                for source in unsafe_sources:
                    if source in [s.lower() for s in sources]:
                        issues.append(f"default-src包含不安全的来源: {source}")
            
            if name == "script-src":
                has_script_src = True
                sources = parts[1:] if len(parts) > 1 else []
                
                unsafe_sources = ["'unsafe-inline'", "'unsafe-eval'"]
                for source in unsafe_sources:
                    if source in [s.lower() for s in sources]:
                        issues.append(f"script-src包含不安全的来源: {source}")
            
            if name == "report-uri" or name == "report-to":
                pass
        
        if not has_default_src and not has_script_src:
            issues.append("建议配置default-src或script-src指令")
        
        if "unsafe-inline" in value.lower() and not any(d in value.lower() for d in ["nonce-", "sha256-", "sha384-", "sha512-"]):
            issues.append("使用unsafe-inline但未配合nonce或hash，存在XSS风险")
        
        if issues:
            return True, f"配置需注意: {'; '.join(issues)}"
        
        return True, "配置合理"

    def validate_x_xss_protection(self, value: str) -> Tuple[bool, str]:
        if not value or not value.strip():
            return False, "X-XSS-Protection值为空"
        
        value_lower = value.strip().lower()
        
        if value_lower == "0":
            return False, "XSS保护已禁用"
        
        if value_lower == "1" or value_lower == "1; mode=block":
            if "mode=block" not in value_lower:
                return True, "建议添加 mode=block 以启用严格模式"
            return True, "配置合理"
        
        return False, f"无效值: {value}（有效值: 0, 1, 1; mode=block）"

    def validate_referrer_policy(self, value: str) -> Tuple[bool, str]:
        if not value or not value.strip():
            return False, "Referrer-Policy值为空"
        
        valid_policies = [
            "no-referrer",
            "no-referrer-when-downgrade",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
            "unsafe-url",
        ]
        
        value_lower = value.strip().lower()
        
        policies = [p.strip() for p in value_lower.split(",")]
        
        for policy in policies:
            if policy not in valid_policies:
                return False, f"无效策略: {policy}"
        
        secure_policies = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"]
        if any(p in secure_policies for p in policies):
            return True, "配置合理（安全策略）"
        
        return True, "配置合理"

    def validate_permissions_policy(self, value: str) -> Tuple[bool, str]:
        if not value or not value.strip():
            return False, "Permissions-Policy值为空"
        
        if value.strip():
            return True, "已配置Permissions-Policy"
        
        return True, "配置合理"

    def check_url(self, url: str) -> Dict[str, Any]:
        result = {
            "url": url,
            "timestamp": datetime.now().isoformat(),
            "headers": {},
            "checks": [],
            "summary": {"high": 0, "medium": 0, "low": 0, "info": 0},
            "error": None,
        }

        try:
            parsed = urlparse(url)
            if not parsed.scheme:
                url = f"https://{url}"
                parsed = urlparse(url)

            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path += f"?{parsed.query}"

            if parsed.scheme == "https":
                conn = HTTPSConnection(
                    host,
                    port,
                    timeout=self.timeout,
                    context=ssl._create_unverified_context()
                )
            else:
                conn = HTTPConnection(host, port, timeout=self.timeout)

            conn.request("GET", path)
            response = conn.getresponse()
            
            headers = {k.lower(): v for k, v in response.getheaders()}
            result["status_code"] = response.status
            
            conn.close()

            for header_name, config in self.SECURITY_HEADERS.items():
                header_key = header_name.lower()
                check_result = {
                    "header": header_name,
                    "name": config["name"],
                    "description": config["description"],
                    "exists": False,
                    "value": None,
                    "valid": False,
                    "message": "",
                    "risk_level": config["risk_level"],
                }

                if header_key in headers:
                    check_result["exists"] = True
                    check_result["value"] = headers[header_key]
                    
                    validator = getattr(self, config["validator"])
                    valid, message = validator(headers[header_key])
                    check_result["valid"] = valid
                    check_result["message"] = message
                    
                    if valid:
                        result["summary"]["info"] += 1
                    else:
                        result["summary"][config["risk_level"]] += 1
                else:
                    check_result["message"] = "缺少该安全头"
                    if config["required"]:
                        result["summary"][config["risk_level"]] += 1
                    else:
                        result["summary"]["low"] += 1

                result["checks"].append(check_result)
                result["headers"][header_name] = headers.get(header_key)

        except Exception as e:
            result["error"] = str(e)

        return result

    def check_urls_from_file(self, file_path: str) -> List[Dict[str, Any]]:
        self.results = []
        
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                urls = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception as e:
            print(f"读取URL文件失败: {e}")
            return []

        total = len(urls)
        print(f"共发现 {total} 个URL待检查\n")

        for i, url in enumerate(urls, 1):
            print(f"[{i}/{total}] 检查: {url}")
            result = self.check_url(url)
            self.results.append(result)
            
            if result["error"]:
                print(f"  错误: {result['error']}")
            else:
                issues = sum(result["summary"].values()) - result["summary"]["info"]
                if issues > 0:
                    print(f"  发现 {issues} 个问题")
                else:
                    print("  无问题")
            print()

        return self.results

    def print_console_report(self):
        if not self.results:
            print("没有检查结果")
            return

        for result in self.results:
            print("=" * 80)
            print(f"URL: {result['url']}")
            print(f"时间: {result['timestamp']}")
            
            if result.get("error"):
                print(f"\n错误: {result['error']}")
                print("=" * 80)
                continue

            print("\n安全头检查结果:")
            print("-" * 80)
            print(f"{'安全头':<30} {'状态':<10} {'风险':<8} {'说明'}")
            print("-" * 80)

            for check in result["checks"]:
                status = "✓" if (check["exists"] and check["valid"]) else ("⚠" if check["exists"] else "✗")
                risk = check["risk_level"].upper()
                
                color = self.RISK_COLORS.get(check["risk_level"], self.RISK_COLORS["info"])
                if check["exists"] and check["valid"]:
                    color = self.RISK_COLORS["info"]
                
                print(f"{color}{check['header']:<30} {status:<10} {risk:<8} {check['message']}{self.RISK_COLORS['reset']}")

            print("-" * 80)
            total_issues = sum(result["summary"].values()) - result["summary"]["info"]
            print(f"摘要: {total_issues} 个问题需要注意")
            print(f"  高危: {result['summary']['high']}, 中危: {result['summary']['medium']}, 低危: {result['summary']['low']}")
            print("=" * 80)
            print()

    def export_csv_report(self, output_path: str):
        if not self.results:
            print("没有检查结果可导出")
            return

        try:
            with open(output_path, "w", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                
                writer.writerow(["安全响应头检查报告"])
                writer.writerow(["生成时间", datetime.now().isoformat()])
                writer.writerow([])
                
                for result in self.results:
                    writer.writerow(["URL", result["url"]])
                    writer.writerow(["检查时间", result["timestamp"]])
                    
                    if result.get("error"):
                        writer.writerow(["错误", result["error"]])
                        writer.writerow([])
                        continue
                    
                    writer.writerow([])
                    writer.writerow(["安全头", "名称", "是否存在", "值", "是否有效", "风险等级", "说明"])
                    
                    for check in result["checks"]:
                        writer.writerow([
                            check["header"],
                            check["name"],
                            "是" if check["exists"] else "否",
                            check["value"] or "",
                            "是" if check["valid"] else "否",
                            check["risk_level"],
                            check["message"],
                        ])
                    
                    writer.writerow([])
                    writer.writerow(["问题摘要"])
                    writer.writerow(["高危", result["summary"]["high"]])
                    writer.writerow(["中危", result["summary"]["medium"]])
                    writer.writerow(["低危", result["summary"]["low"]])
                    writer.writerow(["通过", result["summary"]["info"]])
                    writer.writerow([])

            print(f"CSV报告已导出到: {output_path}")
        except Exception as e:
            print(f"导出CSV报告失败: {e}")

    def export_json_report(self, output_path: str):
        if not self.results:
            print("没有检查结果可导出")
            return

        try:
            report = {
                "report_title": "安全响应头检查报告",
                "generated_at": datetime.now().isoformat(),
                "results": self.results,
            }

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)

            print(f"JSON报告已导出到: {output_path}")
        except Exception as e:
            print(f"导出JSON报告失败: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="安全响应头检查工具 - 检查Web应用的CSP、HSTS、X-Frame-Options等安全响应头配置",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python security_header_checker.py -f urls.txt
  python security_header_checker.py -f urls.txt -t 15
  python security_header_checker.py -f urls.txt -o report.csv
  python security_header_checker.py -f urls.txt -o report.json --format json
        """,
    )

    parser.add_argument(
        "-f", "--file",
        required=True,
        help="包含URL列表的文件路径（每行一个URL，支持#注释）",
    )

    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=10,
        help="请求超时时间（秒），默认10秒",
    )

    parser.add_argument(
        "-o", "--output",
        help="输出报告文件路径（支持.csv和.json格式）",
    )

    parser.add_argument(
        "--format",
        choices=["csv", "json"],
        default="csv",
        help="输出报告格式，默认csv",
    )

    parser.add_argument(
        "--no-console",
        action="store_true",
        help="不在控制台打印报告",
    )

    args = parser.parse_args()

    print("=" * 80)
    print("安全响应头检查工具")
    print("=" * 80)
    print(f"URL文件: {args.file}")
    print(f"超时时间: {args.timeout}秒")
    if args.output:
        print(f"输出文件: {args.output}")
        print(f"输出格式: {args.format}")
    print()

    checker = SecurityHeaderChecker(timeout=args.timeout)
    checker.check_urls_from_file(args.file)

    if not args.no_console:
        checker.print_console_report()

    if args.output:
        if args.format == "csv":
            checker.export_csv_report(args.output)
        else:
            checker.export_json_report(args.output)

    print("\n检查完成！")


if __name__ == "__main__":
    main()
