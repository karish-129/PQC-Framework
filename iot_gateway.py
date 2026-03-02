import cal
import os
import json
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class IoTSensor:
    """A legacy constrained device using classical AES-128-GCM."""
    def __init__(self, psk):
        self.psk = psk # 16-byte Pre-Shared Key

    def send_reading(self, temperature):
        # Constrained devices use simple, fast encryption
        aes = AESGCM(self.psk)
        nonce = os.urandom(12)
        payload = json.dumps({
            "sensor_id": "temp_probe_01",
            "temp": temperature,
            "unit": "C"
        }).encode()
        ciphertext = aes.encrypt(nonce, payload, None)
        return nonce + ciphertext

class EdgeGateway:
    """A PQC-capable bridge translating Legacy traffic to Quantum-Safe traffic."""
    def __init__(self, sensor_psk, cloud_public_key):
        self.sensor_psk = sensor_psk
        self.cloud_pk = cloud_public_key
        self.pq_engine = cal.Kyber768()

    def process_and_forward(self, legacy_packet):
        # 1. Decrypt legacy sensor data
        nonce, ciphertext = legacy_packet[:12], legacy_packet[12:]
        aes = AESGCM(self.sensor_psk)
        raw_data = aes.decrypt(nonce, ciphertext, None)
        
        # 2. Re-encrypt with Post-Quantum Protection
        print("[GATEWAY] Legacy packet received. Upgrading to PQC tunnel...")
        pqc_ct, pqc_ss = self.pq_engine.encapsulate(self.cloud_pk)
        
        # We use the PQC shared secret to encrypt the payload for the cloud
        cloud_aes = AESGCM(pqc_ss)
        cloud_nonce = os.urandom(12)
        pqc_payload = cloud_aes.encrypt(cloud_nonce, raw_data, None)
        
        return pqc_ct, cloud_nonce, pqc_payload

class CloudBackend:
    """The central storage that only accepts PQC-wrapped data."""
    def __init__(self):
        self.pq_engine = cal.Kyber768()
        self.pk, self.sk = self.pq_engine.generate_keypair()
        self.database = []

    def receive_packet(self, pqc_ct, nonce, payload):
        # 1. Recover PQC secret using private key
        pqc_ss = self.pq_engine.decapsulate(pqc_ct, self.sk)
        
        # 2. Decrypt data
        cloud_aes = AESGCM(pqc_ss)
        raw_data = cloud_aes.decrypt(nonce, payload, None)
        
        reading = json.loads(raw_data)
        reading['timestamp'] = time.strftime('%H:%M:%S')
        self.database.append(reading)
        return reading

if __name__ == "__main__":
    # Pre-shared key between Sensor and Gateway
    SHARED_PSK = b"legacy_secret_16"
    
    # Initialize components
    cloud = CloudBackend()
    sensor = IoTSensor(SHARED_PSK)
    gateway = EdgeGateway(SHARED_PSK, cloud.pk)

    print("--- IOT PQC GATEWAY SIMULATION ---")
    
    readings = [23.4, 23.6, 23.1, 23.8, 23.5]
    
    for i, temp in enumerate(readings, 1):
        # 1. Sensor transmits
        legacy_packet = sensor.send_reading(temp)
        print(f"\n[SENSOR]  Sent Reading {i}: {temp}°C (AES-128 Encrypted)")
        
        # 2. Gateway translates
        p_ct, p_nonce, p_payload = gateway.process_and_forward(legacy_packet)
        
        # 3. Cloud receives
        data = cloud.receive_packet(p_ct, p_nonce, p_payload)
        print(f"[CLOUD]   Stored PQC Data: ID={data['sensor_id']} | T={data['temp']}°C | TIME={data['timestamp']}")

    print("\nSECURITY BOUNDARY SUMMARY:")
    print("  Sensor \u2192 Gateway : AES-128-GCM (Classical Legacy)")
    print("  Gateway \u2192 Cloud  : Kyber768 + AES-256-GCM (Post-Quantum)")
    print("---------------------------------------------------------")
    print(f"Total Readings in Cloud: {len(cloud.database)}")