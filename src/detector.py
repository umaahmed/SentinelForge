import re
import math
import hashlib
from src.patterns import EMAIL_PATTERN, PHONE_PATTERN, CARD_PATTERN, CNIC_PATTERN, CONTEXT_KEYWORDS

def generate_file_hash(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception:
        return "HASH_GENERATION_FAILED"

def clean_payload(raw_bytes):
    chunks = re.findall(b'[\x20-\x7E]{5,}', raw_bytes)
    return b" \n ".join(chunks).decode('ascii', errors='ignore')

def luhn_checksum(card_number):
    digits = [int(d) for d in str(card_number) if d.isdigit()]
    if not digits: return False
    checksum = digits[-1]
    payload = digits[:-1][::-1]
    for i, digit in enumerate(payload):
        if i % 2 == 0:
            digit *= 2
            if digit > 9: digit -= 9
        checksum += digit
    return checksum % 10 == 0

def has_context(full_text, match_start, match_end, window=60):
    start = max(0, match_start - window)
    end = min(len(full_text), match_end + window)
    context_window = full_text[start:end].lower()
    return any(word in context_window for word in CONTEXT_KEYWORDS)

def calculate_shannon_entropy(data_string):
    if not data_string: return 0
    entropy = 0
    for char in set(data_string):
        probability = data_string.count(char) / len(data_string)
        entropy -= probability * math.log2(probability)
    return entropy

def calculate_risk_score(base_type, context_found, entropy=0.0):
    """
    Computes a weighted risk score (0 to 100).
    Base Type Weight + Context Multiplier + Entropy Modifier
    """
    score = 0
    
    if base_type == "CNIC":
        score = 80
        if context_found: score += 10
        
    elif base_type == "CREDIT_CARD":
        score = 60
        if context_found: score += 25
        
    elif base_type == "EMAIL":
        score = 25
        
    elif base_type == "SECRET":
        score = 75
        if entropy > 4.0: score += 15
        if context_found: score += 10
        
    elif base_type == "ANOMALY":
        score = 85
        if context_found: score += 15

    # Cap score at 100
    score = min(score, 100)
    
    # Translate to label
    if score >= 90: label = "CRITICAL"
    elif score >= 70: label = "HIGH"
    elif score >= 40: label = "MEDIUM"
    else: label = "LOW"
    
    return score, label

def detect_behavioral_anomalies(text):
    findings = []
    chunk_size = 256
    chunks = [text[i:i+chunk_size] for i in range(0, len(text), chunk_size)]
    if len(chunks) < 4: return findings

    entropies = [calculate_shannon_entropy(c) for c in chunks]
    mean_entropy = sum(entropies) / len(entropies)
    variance = sum((e - mean_entropy) ** 2 for e in entropies) / len(entropies)
    std_dev = math.sqrt(variance)

    threshold = mean_entropy + (2 * std_dev)
    if threshold < 4.0: threshold = 4.0

    exfil_keywords = ['backup', 'export', 'temp', 'dump', 'archive', 'cache']

    for idx, chunk in enumerate(chunks):
        chunk_ent = entropies[idx]
        if chunk_ent > threshold:
            chunk_lower = chunk.lower()
            context_found = any(kw in chunk_lower for kw in exfil_keywords)
            if context_found:
                clean_chunk = re.sub(r'\s+', ' ', chunk).strip()
                score, label = calculate_risk_score("ANOMALY", context_found)
                findings.append({
                    "type": "BEHAVIORAL_ANOMALY", "value": clean_chunk[:30] + "...", 
                    "masked": "[OBFUSCATED_PAYLOAD_LOCKED]", "risk": label, "score": score,
                    "rationale": f"Z-Score anomaly. Entropy ({round(chunk_ent, 2)}) exceeded baseline ({round(mean_entropy, 2)}). Final Risk Metric: {score}/100."
                })
    return findings

def mask_value(value, leak_type):
    if leak_type == "CREDIT_CARD":
        clean = "".join(filter(str.isdigit, value))
        return f"{clean[:4]}****{clean[-4:]}"
    if leak_type == "CNIC": return f"{value[:5]}*******{value[-1]}"
    if leak_type == "EMAIL":
        parts = value.split('@')
        return f"{parts[0][0]}***@{parts[1]}" if len(parts) == 2 else "***"
    return "****"

def detect_leaks(text):
    findings = []
    
    for match in re.finditer(CNIC_PATTERN, text):
        val = match.group()
        context = has_context(text, match.start(), match.end())
        score, label = calculate_risk_score("CNIC", context)
        findings.append({
            "type": "CNIC", "value": val, "masked": mask_value(val, "CNIC"),
            "risk": label, "score": score, "rationale": f"Matches Pakistan CNIC format. Context factor applied. Final Risk Metric: {score}/100."
        })

    for match in re.finditer(CARD_PATTERN, text):
        val = match.group()
        clean = "".join(filter(str.isdigit, val))
        if 13 <= len(clean) <= 16 and luhn_checksum(clean):
            context = has_context(text, match.start(), match.end())
            score, label = calculate_risk_score("CREDIT_CARD", context)
            reason = "Passed ISO 7812 Luhn Checksum. "
            reason += "Context validated. " if context else "No context found. "
            findings.append({
                "type": "CREDIT_CARD", "value": val, "masked": mask_value(val, "CREDIT_CARD"),
                "risk": label, "score": score, "rationale": f"{reason}Final Risk Metric: {score}/100."
            })

    for match in re.finditer(EMAIL_PATTERN, text):
        val = match.group()
        score, label = calculate_risk_score("EMAIL", False)
        findings.append({
            "type": "EMAIL", "value": val, "masked": mask_value(val, "EMAIL"), 
            "risk": label, "score": score, "rationale": f"Standard email pattern. Final Risk Metric: {score}/100."
        })

    potential_secrets = re.findall(r'\b[a-zA-Z0-9]{20,64}\b', text)
    cloud_keywords = ['aws', 'key', 'secret', 'token', 'api']

    for secret in potential_secrets:
        ent = calculate_shannon_entropy(secret)
        if ent > 3.2:
            start = max(0, text.find(secret) - 60)
            end = min(len(text), text.find(secret) + len(secret) + 60)
            context_window = text[start:end].lower()
            context = any(word in context_window for word in cloud_keywords)
            
            if context:
                score, label = calculate_risk_score("SECRET", context, ent)
                findings.append({
                    "type": "CRYPTOGRAPHIC_SECRET", "value": secret, 
                    "masked": f"{secret[:4]}[ENTROPY_LOCKED]{secret[-4:]}", 
                    "risk": label, "score": score, 
                    "rationale": f"Shannon Entropy ({round(ent, 2)}) indicates token. Final Risk Metric: {score}/100."
                })

    findings.extend(detect_behavioral_anomalies(text))
    return findings