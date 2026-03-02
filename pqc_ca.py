import cal
import json
import os
import hashlib
import datetime
import uuid

class CertificateAuthority:
    def __init__(self):
        self.pq_engine = cal.Dilithium3()
        self.cert_dir = "certificates"
        os.makedirs(self.cert_dir, exist_ok=True)
        self.revocation_list_path = os.path.join(self.cert_dir, "revocation_list.json")
        if not os.path.exists(self.revocation_list_path):
            self._save_revocation_list([])

    def _save_revocation_list(self, serials):
        with open(self.revocation_list_path, 'w') as f:
            json.dump(serials, f)

    def _get_revocation_list(self):
        with open(self.revocation_list_path, 'r') as f:
            return json.load(f)

    def issue_certificate(self, subject, public_key, issuer_cert=None, issuer_sk=None, is_ca=False):
        """Builds a PQC certificate signed with Dilithium3"""
        serial = str(uuid.uuid4())
        issuer_name = issuer_cert['subject'] if issuer_cert else subject # Self-signed if no issuer
        
        cert = {
            "version": "PQC-v1",
            "serial": serial,
            "algorithm": "Dilithium3",
            "issuer": issuer_name,
            "subject": subject,
            "not_before": datetime.datetime.now().isoformat(),
            "not_after": (datetime.datetime.now() + datetime.timedelta(days=365)).isoformat(),
            "public_key_hex": public_key.hex(),
            "key_usage": "Certificate Signing" if is_ca else "Digital Signature"
        }

        # Sign the certificate
        cert_data = json.dumps(cert, sort_keys=True).encode()
        cert["fingerprint_sha256"] = hashlib.sha256(cert_data).hexdigest()
        
        # Use the provided signing key, or the entity's own key for root self-sign
        signing_key = issuer_sk if issuer_sk else None 
        # In this demo, if signing_key is None, the caller must handle the root sk
        
        return cert, cert_data

    def verify_certificate(self, cert, issuer_public_key_hex):
        """Verifies Dilithium3 signature on a certificate"""
        pub_key = bytes.fromhex(issuer_public_key_hex)
        sig = bytes.fromhex(cert["signature_hex"])
        
        # Reconstruct data that was signed
        cert_to_verify = cert.copy()
        del cert_to_verify["signature_hex"]
        del cert_to_verify["fingerprint_sha256"]
        
        data = json.dumps(cert_to_verify, sort_keys=True).encode()
        return self.pq_engine.verify(data, sig, pub_key)

if __name__ == "__main__":
    ca_manager = CertificateAuthority()
    
    print("[ROOT CA] Generating Dilithium3 keypair...")
    root_pk, root_sk = ca_manager.pq_engine.generate_keypair()
    
    # Create Root
    root_cert_dict, root_data = ca_manager.issue_certificate("PQC Root Global CA", root_pk, is_ca=True)
    root_cert_dict["signature_hex"] = ca_manager.pq_engine.sign(root_data, root_sk).hex()
    
    print("[ROOT CA] Self-signed certificate created.")

    # Create Intermediate
    print("[INTERMEDIATE CA] Generating keypair...")
    int_pk, int_sk = ca_manager.pq_engine.generate_keypair()
    int_cert_dict, int_data = ca_manager.issue_certificate("PQC Issuing CA Level 1", int_pk, root_cert_dict, root_sk, is_ca=True)
    int_cert_dict["signature_hex"] = ca_manager.pq_engine.sign(int_data, root_sk).hex()
    
    print("[INTERMEDIATE CA] Signed by Root CA \u2713")

    # Create End Entity
    print("[END ENTITY] Issuing certificate for: www.quantum-safe-web.com")
    ee_pk, ee_sk = ca_manager.pq_engine.generate_keypair()
    ee_cert_dict, ee_data = ca_manager.issue_certificate("www.quantum-safe-web.com", ee_pk, int_cert_dict, int_sk)
    ee_cert_dict["signature_hex"] = ca_manager.pq_engine.sign(ee_data, int_sk).hex()
    
    print("[END ENTITY] Signed by Intermediate CA \u2713")

    # Save to Disk
    files = [("root_ca.json", root_cert_dict), ("intermediate_ca.json", int_cert_dict), ("end_entity.json", ee_cert_dict)]
    for name, content in files:
        with open(os.path.join(ca_manager.cert_dir, name), 'w') as f:
            json.dump(content, f, indent=4)

    print(f"\n[VERIFY] Chain verification logic:")
    v1 = ca_manager.verify_certificate(ee_cert_dict, int_cert_dict["public_key_hex"])
    print(f"   - End Entity signed by Intermediate: {str(v1).upper()}")
    
    v2 = ca_manager.verify_certificate(int_cert_dict, root_cert_dict["public_key_hex"])
    print(f"   - Intermediate signed by Root: {str(v2).upper()}")

    print("\n[SAVE] All certificates saved to certificates/ directory.")