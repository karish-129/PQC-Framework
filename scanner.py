import os
import re
import json

class CryptoScanner:
    def __init__(self):
        # Rules: Regex Pattern, Algorithm, Risk Level, Recommendation
        self.rules = [
            (r"RSA\.generate|rsa\.newkeys|RS256|RS512|import rsa", "RSA", "CRITICAL", "Quantum vulnerable: Migrate to Dilithium3"),
            (r"ECDH|ECDSA|secp256k1|P-256|ECC", "ECC", "CRITICAL", "Quantum vulnerable: Migrate to Kyber768"),
            (r"DiffieHellman|DHE|dh\.generate", "Diffie-Hellman", "CRITICAL", "Quantum vulnerable: Use Kyber KEM"),
            (r"hashlib\.md5|import md5|MD5\.new", "MD5", "HIGH", "Classically broken: Use SHA-256 or SHA-3"),
            (r"hashlib\.sha1|sha1|SHA\.new", "SHA1", "HIGH", "Classically weak: Use SHA-256+"),
            (r"AES-128|aes_128", "AES-128", "MEDIUM", "Quantum weak: Upgrade to AES-256 for 128-bit quantum security")
        ]

    def scan_directory(self, path):
        findings = []
        for root, _, files in os.walk(path):
            for file in files:
                if file.endswith((".py", ".js", ".java", ".c", ".go")):
                    file_path = os.path.join(root, file)
                    try:
                        with open(file_path, "r", errors="ignore") as f:
                            for i, line in enumerate(f, 1):
                                for pattern, alg, risk, rec in self.rules:
                                    if re.search(pattern, line):
                                        findings.append({
                                            "file": file,
                                            "line": i,
                                            "code": line.strip()[:50],
                                            "alg": alg,
                                            "risk": risk,
                                            "recommendation": rec
                                        })
                    except Exception as e:
                        print(f"Error reading {file}: {e}")
        return findings

    def generate_report(self, results):
        # Tally risks for summary
        summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
        for r in results:
            summary[r["risk"]] = summary.get(r["risk"], 0) + 1

        with open("cbom.json", "w") as f:
            json.dump(results, f, indent=4)
        
        html_content = f"""
        <html><head><style>
            body {{ font-family: 'Segoe UI', sans-serif; background: #0a0e1a; color: #f1f5f9; padding: 40px; }}
            .summary {{ display: flex; gap: 20px; margin-bottom: 30px; }}
            .box {{ padding: 20px; border-radius: 8px; flex: 1; text-align: center; font-weight: bold; border: 1px solid #1f2937; }}
            table {{ width: 100%; border-collapse: collapse; }}
            th, td {{ padding: 12px; border: 1px solid #1f2937; text-align: left; }}
            th {{ background: #111827; }}
            .CRITICAL {{ background: #ef4444; color: white; }}
            .HIGH {{ background: #f59e0b; color: black; }}
            .MEDIUM {{ background: #eab308; color: black; }}
        </style></head><body>
            <h1>Post-Quantum Migration Audit (CBOM)</h1>
            <div class="summary">
                <div class="box" style="border-top: 5px solid #ef4444">CRITICAL: {summary['CRITICAL']}</div>
                <div class="box" style="border-top: 5px solid #f59e0b">HIGH: {summary['HIGH']}</div>
                <div class="box" style="border-top: 5px solid #eab308">MEDIUM: {summary['MEDIUM']}</div>
            </div>
            <table>
                <tr><th>File</th><th>Line</th><th>Algorithm</th><th>Risk</th><th>Fix</th></tr>
                {"".join([f"<tr><td>{r['file']}</td><td>{r['line']}</td><td>{r['alg']}</td><td class='{r['risk']}'>{r['risk']}</td><td>{r['recommendation']}</td></tr>" for r in results])}
            </table>
        </body></html>
        """
        with open("report.html", "w") as f:
            f.write(html_content)

if __name__ == "__main__":
    os.makedirs("sample_code", exist_ok=True)
    with open("sample_code/auth.py", "w") as f:
        f.write("import rsa\nkey = RSA.generate(2048)\nh = hashlib.md5(b'data')")
    
    scanner = CryptoScanner()
    print("[SCAN] Analyzing directory: sample_code/")
    results = scanner.scan_directory("sample_code")
    scanner.generate_report(results)
    print(f"[REPORT] CBOM saved. Open report.html to view findings.")