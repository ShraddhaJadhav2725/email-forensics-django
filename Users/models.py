
from django.db import models
from django.db.models import CASCADE


# =========================================================
# USER REGISTRATION MODEL
# =========================================================

class UserRegister_Model(models.Model):

    fname = models.CharField(max_length=300)

    lname = models.CharField(max_length=300)

    email = models.EmailField(unique=True)

    userid = models.CharField(max_length=200, unique=True)

    password = models.CharField(max_length=200)

    profile_image = models.ImageField(
        upload_to='profile_images/',
        null=True,
        blank=True
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.email


# =========================================================
# PHISHING LOGIN ATTEMPTS
# =========================================================

class Phishing_Model(models.Model):

    attack_type = models.CharField(max_length=200)

    text = models.TextField()

    ip_address = models.CharField(
        max_length=100,
        null=True,
        blank=True
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.attack_type


# =========================================================
# SEND MAIL MODEL
# =========================================================

class SendMailModel(models.Model):

    sendermail = models.EmailField(max_length=200)

    to = models.EmailField(max_length=200)

    subject = models.CharField(max_length=300)

    chat = models.TextField()

    spam = models.CharField(max_length=100)

    category = models.CharField(max_length=200)

    spam_score = models.IntegerField(default=0)

    detected_keywords = models.TextField(
        null=True,
        blank=True
    )

    # ==============================
    # FILE ATTACHMENT SUPPORT
    # ==============================

    attachment = models.FileField(
        upload_to='attachments/',
        null=True,
        blank=True
    )

    image_attachment = models.ImageField(
        upload_to='mail_images/',
        null=True,
        blank=True
    )

    attachment_type = models.CharField(
        max_length=100,
        null=True,
        blank=True
    )

    # ==============================
    # EXTRA SECURITY DETAILS
    # ==============================

    sender_ip = models.CharField(
        max_length=100,
        null=True,
        blank=True
    )

    receiver_ip = models.CharField(
        max_length=100,
        null=True,
        blank=True
    )

    is_phishing = models.BooleanField(default=False)

    risk_level = models.CharField(
        max_length=100,
        default='Low'
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.subject


# =========================================================
# PHISHING THREAD / WEBSITE CHECKER
# =========================================================

class PhishingThread_Model(models.Model):

    usid = models.ForeignKey(
        UserRegister_Model,
        on_delete=CASCADE
    )

    website = models.TextField()

    atk = models.CharField(max_length=200)

    risk_score = models.IntegerField(default=0)

    checked_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.website


# =========================================================
# FEEDBACK MODEL
# =========================================================

class FeedbackModel(models.Model):

    username = models.ForeignKey(
        UserRegister_Model,
        on_delete=CASCADE
    )

    feedback = models.TextField()

    rating = models.IntegerField(default=5)

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.username.email


# =========================================================
# ATTACHMENT MALWARE SCAN MODEL
# =========================================================

class MalwareScanModel(models.Model):

    user = models.ForeignKey(
        UserRegister_Model,
        on_delete=CASCADE
    )

    filename = models.CharField(max_length=300)

    file_type = models.CharField(max_length=100)

    scan_result = models.CharField(max_length=200)

    malware_detected = models.BooleanField(default=False)

    uploaded_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.filename