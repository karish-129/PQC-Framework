import cal
import os
import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class HybridHandshake:
    def __init__(self):
        # Initialize our PQC engine from CAL
        self.pq_engine = cal.Kyber768()

    def derive_hybrid_key(self, ecdh_secret, pq_secret):
        """
        Combines secrets using HKDF-SHA256. 
        Final Session Key = HKDF(ECDH_Secret || PQC_Secret)
        """
        combined_secret = ecdh_secret + pq_secret
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"pqc-hybrid-v1-handshake",
        )
        return hkdf.derive(combined_secret)

def run_handshake_demo():
    print("--- STARTING HYBRID HANDSHAKE (X25519 + Kyber768) ---")
    hh = HybridHandshake()

    # STEP 1: Alice (Client) Initialization
    alice_nonce = os.urandom(16)
    print(f"[STEP 1] Alice -> Bob: ClientHello (nonce: {alice_nonce.hex()})")

    # STEP 2: Bob (Server) Key Generation
    # Bob generates Classical EC key
    bob_ec_priv = x25519.X25519PrivateKey.generate()
    bob_ec_pub = bob_ec_priv.public_key().public_bytes_raw()
    
    # Bob generates PQC Kyber768 key
    bob_pq_pub, bob_pq_priv = hh.pq_engine.generate_keypair()
    
    bob_nonce = os.urandom(16)
    print(f"[STEP 2] Bob -> Alice: ServerHello (nonce: {bob_nonce.hex()})")
    print("         Bob sent: X25519 Public Key + Kyber768 Public Key")

    # STEP 3: Alice (Client) Encapsulation
    # Alice generates her Classical EC key
    alice_ec_priv = x25519.X25519PrivateKey.generate()
    alice_ec_pub = alice_ec_priv.public_key().public_bytes_raw()
    
    # Alice performs Classical ECDH
    alice_ec_ss = alice_ec_priv.exchange(x25519.X25519PublicKey.from_public_bytes(bob_ec_pub))
    
    # Alice performs PQC Kyber768 Encapsulation against Bob's public key
    pq_ct, alice_pq_ss = hh.pq_engine.encapsulate(bob_pq_pub)
    
    print("[STEP 3] Alice: Encapsulating against both Bob's keys...")

    # STEP 4: Key Derivation
    # Alice derives her key
    alice_session_key = hh.derive_hybrid_key(alice_ec_ss, alice_pq_ss)

    # Bob Decapsulates and derives his key
    bob_ec_ss = bob_ec_priv.exchange(x25519.X25519PublicKey.from_public_bytes(alice_ec_pub))
    bob_pq_ss = hh.pq_engine.decapsulate(pq_ct, bob_pq_priv)
    bob_session_key = hh.derive_hybrid_key(bob_ec_ss, bob_pq_ss)

    print("[STEP 4] Both: Deriving session key via HKDF-SHA256")
    
    # Verify both derived the same key (Fingerprint check)
    fingerprint = hashlib.sha256(alice_session_key).hexdigest()[:16]
    print(f"[STEP 5] Session key fingerprint: {fingerprint}...")

    # STEP 6: Secure Messaging (AES-256-GCM)
    aes = AESGCM(alice_session_key)
    msg_nonce = os.urandom(12) # Replay prevention via unique IV/Nonce
    plaintext = b"Hello Post-Quantum World! This is Alice."
    
    ciphertext = aes.encrypt(msg_nonce, plaintext, None)
    print(f'[STEP 6] Alice encrypted: "{plaintext.decode()}"')

    # Bob decrypts
    bob_aes = AESGCM(bob_session_key)
    decrypted = bob_aes.decrypt(msg_nonce, ciphertext, None)
    print(f'[STEP 6] Bob decrypted: "{decrypted.decode()}"')

    if alice_session_key == bob_session_key and decrypted == plaintext:
        print("\nSUCCESS: Hybrid handshake complete")
        print("Security Level: Breaking this requires breaking BOTH X25519 AND Kyber768.")
    else:
        print("\nFAILURE: Key mismatch or decryption error.")

if __name__ == "__main__":
    run_handshake_demo()