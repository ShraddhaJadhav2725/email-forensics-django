import re
from django.core.exceptions import ValidationError

def validate_email(email):

    if not email:
        raise ValidationError("Email cannot be empty")

    pattern = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"

    if not re.match(pattern, email):
        raise ValidationError("Invalid email format")

    if email.count("@") != 1:
        raise ValidationError("Email must contain exactly one @")

    if email.startswith(".") or email.endswith("."):
        raise ValidationError("Email cannot start or end with dot")

    if ".." in email:
        raise ValidationError("Email cannot contain consecutive dots")

    return email