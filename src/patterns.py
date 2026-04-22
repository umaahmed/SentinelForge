import re

# Email: Basic RFC 5322 logic
EMAIL_PATTERN = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'

# Phone: Focused on Pakistan formats (+92 or 03xx)
PHONE_PATTERN = r'(\+92|92|0)(3\d{2}|\d{2})[ -]?\d{7}'

# Credit Card: 13 to 16 digits with optional spaces/dashes
CARD_PATTERN = r'\b(?:\d[ -]*?){13,16}\b'

# Pakistan CNIC: 5 digits, dash, 7 digits, dash, 1 digit
CNIC_PATTERN = r'\b\d{5}-\d{7}-\d{1}\b'

# Keywords that give us "Confidence" that a number is a real credit card
# This reduces the 163 false positives in your PDF files
CONTEXT_KEYWORDS = ['visa', 'mastercard', 'credit', 'card', 'expiry', 'cvv', 'account', 'bank', 'payment', 'transaction']