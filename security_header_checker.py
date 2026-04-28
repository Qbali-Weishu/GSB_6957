#!/usr/bin/env python3
"""
安全响应头检查工具
检查Web应用的CSP、HSTS、X-Frame-Options等安全响应头配置
"""

import argparse
import csv
import json
import os
import re
import ssl
import sys
from datetime import datetime
from http.client import HTTPSConnection, HTTPConnection
from typing import Dict, List, Tuple, Any, Optional
from urllib.parse import urlparse, urljoin


class SecurityHeaderChecker:
    SECURITY_HEADERS = {
        "Strict-Transport-Security": {
            "name": "HSTS",
            "description": "强制浏览器使用HTTPS连接",
            "risk_level": "high",
            "required": True,
            "validator": "validate_hsts",
            "https_only": True,
        },
        "X-Frame-Options": {
            "name": "X-Frame-Options",
            "description": "防止点击劫持攻击",
            "risk_level": "high",
            "required": True,
            "validator": "validate_x_frame_options",
            "https_only": False,
        },
        "X-Content-Type-Options": {
            "name": "X-Content-Type-Options",
            "description": "防止MIME类型嗅探",
            "risk_level": "medium",
            "required": True,
            "validator": "validate_x_content_type_options",
            "https_only": False,
        },
        "Content-Security-Policy": {
            "name": "CSP",
            "description": "内容安全策略，防止XSS和数据注入",
            "risk_level": "high",
            "required": True,
            "validator": "validate_csp",
            "https_only": False,
        },
        "X-XSS-Protection": {
            "name": "X-XSS-Protection",
            "description": "启用浏览器XSS过滤器",
            "risk_level": "low",
            "required": False,
            "validator": "validate_x_xss_protection",
            "https_only": False,
        },
        "Referrer-Policy": {
            "name": "Referrer-Policy",
            "description": "控制Referer头信息",
            "risk_level": "low",
            "required": False,
            "validator": "validate_referrer_policy",
            "https_only": False,
        },
        "Permissions-Policy": {
            "name": "Permissions-Policy",
            "description": "控制浏览器API和特性的使用",
            "risk_level": "low",
            "required": False,
            "validator": "validate_permissions_policy",
            "https_only": False,
        },
    }

    RISK_COLORS = {
        "high": "\033[91m",
        "medium": "\033[93m",
        "low": "\033[94m",
        "info": "\033[92m",
        "pass": "\033[92m",
        "skip": "\033[90m",
        "reset": "\033[0m",
    }

    REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
    MAX_REDIRECTS = 5

    def __init__(self, timeout: int = 10, verify_ssl: bool = True):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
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

    def _get_ssl_context(self) -> Optional[ssl.SSLContext]:
        if self.verify_ssl:
            return ssl.create_default_context()
        else:
            return ssl._create_unverified_context()

    def _make_request(self, url: str, redirect_count: int = 0) -> Dict[str, Any]:
        if redirect_count >= self.MAX_REDIRECTS:
            return {
                "error": f"重定向次数超过限制 ({self.MAX_REDIRECTS}次)",
                "redirect_chain": [],
            }

        redirect_chain = []
        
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
                    context=self._get_ssl_context()
                )
            else:
                conn = HTTPConnection(host, port, timeout=self.timeout)

            conn.request("GET", path)
            response = conn.getresponse()
            
            headers = {k.lower(): v for k, v in response.getheaders()}
            status_code = response.status
            
            conn.close()

            redirect_info = {
                "url": url,
                "status_code": status_code,
                "scheme": parsed.scheme,
            }
            redirect_chain.append(redirect_info)

            if status_code in self.REDIRECT_STATUS_CODES:
                location = headers.get("location")
                if location:
                    new_url = urljoin(url, location)
                    redirect_result = self._make_request(new_url, redirect_count + 1)
                    redirect_chain.extend(redirect_result.get("redirect_chain", []))
                    
                    if redirect_result.get("error"):
                        return {
                            "error": redirect_result["error"],
                            "redirect_chain": redirect_chain,
                        }
                    
                    return {
                        "url": redirect_result["url"],
                        "status_code": redirect_result["status_code"],
                        "headers": redirect_result["headers"],
                        "scheme": redirect_result["scheme"],
                        "redirect_chain": redirect_chain,
                    }

            return {
                "url": url,
                "status_code": status_code,
                "headers": headers,
                "scheme": parsed.scheme,
                "redirect_chain": redirect_chain,
            }

        except ssl.SSLError as e:
            return {
                "error": f"SSL证书验证失败: {str(e)} (使用 --no-verify 参数可跳过证书验证)",
                "redirect_chain": redirect_chain,
            }
        except Exception as e:
            return {
                "error": str(e),
                "redirect_chain": redirect_chain,
            }

    def check_url(self, url: str) -> Dict[str, Any]:
        result = {
            "original_url": url,
            "url": url,
            "timestamp": datetime.now().isoformat(),
            "headers": {},
            "checks": [],
            "summary": {"high": 0, "medium": 0, "low": 0, "info": 0, "skip": 0, "pass": 0},
            "error": None,
            "status_code": None,
            "scheme": None,
            "redirect_chain": [],
            "has_issues": False,
        }

        request_result = self._make_request(url)
        
        if request_result.get("error"):
            result["error"] = request_result["error"]
            result["redirect_chain"] = request_result.get("redirect_chain", [])
            return result

        result["url"] = request_result["url"]
        result["status_code"] = request_result["status_code"]
        result["scheme"] = request_result["scheme"]
        result["headers"] = request_result["headers"]
        result["redirect_chain"] = request_result.get("redirect_chain", [])

        headers = request_result["headers"]
        scheme = request_result["scheme"]
        is_https = scheme == "https"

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
                "effective_risk": "skip",
                "skipped": False,
                "passed": False,
            }

            if config.get("https_only", False) and not is_https:
                check_result["skipped"] = True
                check_result["message"] = "HSTS仅对HTTPS有效，HTTP请求跳过检查"
                check_result["effective_risk"] = "skip"
                result["summary"]["skip"] += 1
            else:
                if header_key in headers:
                    check_result["exists"] = True
                    check_result["value"] = headers[header_key]
                    
                    validator = getattr(self, config["validator"])
                    valid, message = validator(headers[header_key])
                    check_result["valid"] = valid
                    check_result["message"] = message
                    
                    if valid:
                        check_result["passed"] = True
                        check_result["effective_risk"] = "pass"
                        result["summary"]["pass"] += 1
                        result["summary"]["info"] += 1
                    else:
                        check_result["effective_risk"] = config["risk_level"]
                        result["summary"][config["risk_level"]] += 1
                        result["has_issues"] = True
                else:
                    check_result["message"] = "缺少该安全头"
                    if config["required"]:
                        check_result["effective_risk"] = config["risk_level"]
                        result["summary"][config["risk_level"]] += 1
                        result["has_issues"] = True
                    else:
                        check_result["effective_risk"] = "low"
                        result["summary"]["low"] += 1
                        result["has_issues"] = True

            result["checks"].append(check_result)
            result["headers"][header_name] = headers.get(header_key)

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
                if len(result.get("redirect_chain", [])) > 1:
                    for idx, redirect in enumerate(result["redirect_chain"]):
                        print(f"  重定向链 [{idx+1}]: {redirect['status_code']} {redirect['url']}")
                
                if result["has_issues"]:
                    issues = (
                        result["summary"]["high"] + 
                        result["summary"]["medium"] + 
                        result["summary"]["low"]
                    )
                    print(f"  发现 {issues} 个问题")
                else:
                    if result["summary"]["skip"] > 0:
                        print(f"  无问题（跳过 {result['summary']['skip']} 项检查）")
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
            
            all_clear = not result["has_issues"] and result["summary"]["skip"] == 0
            partially_clear = not result["has_issues"] and result["summary"]["skip"] > 0
            
            if all_clear:
                header_color = self.RISK_COLORS["pass"]
            else:
                header_color = ""
            
            print(f"{header_color}URL: {result['url']}{self.RISK_COLORS['reset']}")
            if result["original_url"] != result["url"]:
                print(f"原始URL: {result['original_url']}")
            print(f"时间: {result['timestamp']}")
            
            if result.get("status_code"):
                print(f"状态码: {result['status_code']}")
            
            if len(result.get("redirect_chain", [])) > 1:
                print("重定向链:")
                for idx, redirect in enumerate(result["redirect_chain"]):
                    print(f"  [{idx+1}] {redirect['status_code']} -> {redirect['url']}")
            
            if result.get("error"):
                print(f"\n错误: {result['error']}")
                print("=" * 80)
                continue

            use_normal_color = not result["has_issues"]

            print("\n安全头检查结果:")
            print("-" * 80)
            print(f"{'安全头':<30} {'状态':<10} {'风险':<8} {'说明'}")
            print("-" * 80)

            for check in result["checks"]:
                if check["skipped"]:
                    status = "○"
                    risk = "跳过"
                    color = self.RISK_COLORS["skip"]
                elif check["passed"]:
                    status = "✓"
                    risk = "通过"
                    color = self.RISK_COLORS["pass"]
                elif check["exists"] and not check["valid"]:
                    status = "⚠"
                    risk = check["effective_risk"].upper()
                    color = self.RISK_COLORS.get(check["effective_risk"], self.RISK_COLORS["info"])
                else:
                    status = "✗"
                    risk = check["effective_risk"].upper()
                    color = self.RISK_COLORS.get(check["effective_risk"], self.RISK_COLORS["info"])

                if use_normal_color and not check["skipped"]:
                    color = self.RISK_COLORS["pass"]
                
                print(f"{color}{check['header']:<30} {status:<10} {risk:<8} {check['message']}{self.RISK_COLORS['reset']}")

            print("-" * 80)
            total_issues = (
                result["summary"]["high"] + 
                result["summary"]["medium"] + 
                result["summary"]["low"]
            )
            
            if total_issues > 0:
                issues_color = self.RISK_COLORS["high"] if result["summary"]["high"] > 0 else (
                    self.RISK_COLORS["medium"] if result["summary"]["medium"] > 0 else self.RISK_COLORS["low"]
                )
                print(f"{issues_color}摘要: {total_issues} 个问题需要注意{self.RISK_COLORS['reset']}")
            else:
                if result["summary"]["skip"] > 0:
                    print(f"{self.RISK_COLORS['pass']}摘要: 有效检查通过，跳过 {result['summary']['skip']} 项检查{self.RISK_COLORS['reset']}")
                else:
                    print(f"{self.RISK_COLORS['pass']}摘要: 所有检查通过{self.RISK_COLORS['reset']}")
            
            print(f"  高危: {result['summary']['high']}, 中危: {result['summary']['medium']}, 低危: {result['summary']['low']}")
            if result["summary"]["skip"] > 0:
                print(f"  跳过: {result['summary']['skip']}, 通过: {result['summary']['pass']}")
            else:
                print(f"  通过: {result['summary']['pass']}")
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
                    writer.writerow(["原始URL", result["original_url"]])
                    writer.writerow(["最终URL", result["url"]])
                    writer.writerow(["检查时间", result["timestamp"]])
                    if result.get("status_code"):
                        writer.writerow(["状态码", result["status_code"]])
                    if len(result.get("redirect_chain", [])) > 1:
                        writer.writerow(["重定向次数", len(result["redirect_chain"]) - 1])
                    
                    if result.get("error"):
                        writer.writerow(["错误", result["error"]])
                        writer.writerow([])
                        continue
                    
                    writer.writerow([])
                    writer.writerow(["安全头", "名称", "是否存在", "值", "是否有效", "实际风险", "状态", "说明"])
                    
                    for check in result["checks"]:
                        if check["skipped"]:
                            status = "跳过"
                            actual_risk = "跳过"
                        elif check["passed"]:
                            status = "通过"
                            actual_risk = "通过"
                        else:
                            status = "失败" if not check["valid"] else "通过"
                            actual_risk = check["effective_risk"]
                        
                        writer.writerow([
                            check["header"],
                            check["name"],
                            "是" if check["exists"] else "否",
                            check["value"] or "",
                            "是" if check["valid"] else "否",
                            actual_risk,
                            status,
                            check["message"],
                        ])
                    
                    writer.writerow([])
                    writer.writerow(["问题摘要"])
                    writer.writerow(["高危", result["summary"]["high"]])
                    writer.writerow(["中危", result["summary"]["medium"]])
                    writer.writerow(["低危", result["summary"]["low"]])
                    writer.writerow(["跳过", result["summary"]["skip"]])
                    writer.writerow(["通过", result["summary"]["pass"]])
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


def detect_output_format(output_path: str) -> Optional[str]:
    if not output_path:
        return None
    
    ext = os.path.splitext(output_path)[1].lower()
    
    if ext == ".csv":
        return "csv"
    elif ext == ".json":
        return "json"
    
    return None


def main():
    parser = argparse.ArgumentParser(
        description="安全响应头检查工具 - 检查Web应用的CSP、HSTS、X-Frame-Options等安全响应头配置",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python security_header_checker.py -f urls.txt
  python security_header_checker.py -f urls.txt -t 15
  python security_header_checker.py -f urls.txt -o report.csv
  python security_header_checker.py -f urls.txt -o report.json
  python security_header_checker.py -f urls.txt --no-verify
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
        help="输出报告文件路径（支持.csv和.json格式，根据扩展名自动识别）",
    )

    parser.add_argument(
        "--format",
        choices=["csv", "json"],
        help="输出报告格式（如果指定-o参数，优先根据扩展名自动识别）",
    )

    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="跳过SSL证书验证（默认会验证证书）",
    )

    parser.add_argument(
        "--no-console",
        action="store_true",
        help="不在控制台打印报告",
    )

    args = parser.parse_args()

    output_format = args.format

    if args.output:
        detected_format = detect_output_format(args.output)
        
        if detected_format and args.format and detected_format != args.format:
            print(f"错误: 输出文件扩展名(.{os.path.splitext(args.output)[1]})与指定格式(--format {args.format})冲突")
            print("请修改输出文件扩展名或移除--format参数")
            sys.exit(1)
        elif detected_format and not args.format:
            output_format = detected_format
        elif not detected_format and not args.format:
            output_format = "csv"
    else:
        output_format = args.format or "csv"

    print("=" * 80)
    print("安全响应头检查工具")
    print("=" * 80)
    print(f"URL文件: {args.file}")
    print(f"超时时间: {args.timeout}秒")
    print(f"SSL证书验证: {'跳过' if args.no_verify else '开启'}")
    if args.output:
        print(f"输出文件: {args.output}")
        print(f"输出格式: {output_format}")
    print()

    checker = SecurityHeaderChecker(timeout=args.timeout, verify_ssl=not args.no_verify)
    checker.check_urls_from_file(args.file)

    if not args.no_console:
        checker.print_console_report()

    if args.output:
        if output_format == "csv":
            checker.export_csv_report(args.output)
        else:
            checker.export_json_report(args.output)

    print("\n检查完成！")


if __name__ == "__main__":
    main()
