# Step 1: Use Python 3.11
FROM python:3.11-slim

# Step 2: Set workspace and prevent output buffering
WORKDIR /app
ENV PYTHONUNBUFFERED=1

# Step 3: Install dependencies
RUN pip install --no-cache-dir cryptography

# Step 4: Copy project files
COPY . .

# Step 5: Initialize the PQC environment
RUN python scanner.py && python pqc_ca.py

# Step 6: Expose port 8080
EXPOSE 8080

# Step 7: Final Attestation and Hosting
CMD ["sh", "-c", "python integration_test.py && echo 'Hosting PQC Dashboard at http://localhost:8080' && python -m http.server 8080"]