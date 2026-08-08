











from django.shortcuts import render, redirect, get_object_or_404
from django.db.models import Q
from django.db import IntegrityError
from collections import Counter
import re

from Users.models import (
    UserRegister_Model,
    Phishing_Model,
    SendMailModel,
    PhishingThread_Model,
    FeedbackModel
)
from django.core.exceptions import ValidationError
from utils.validators import validate_email
# =====================================================
# KEYWORDS
# =====================================================

SPAM_KEYWORDS = {
    "attack", "hack", "virus", "malware", "urgent",
    "winner", "lottery", "free", "claim", "password",
    "bank", "verify", "payment", "credit", "account",
    "threat", "danger", "security", "alert", "money",
    "click", "login", "bonus", "offer", "refund",
    "limited", "expire", "gift", "reward", "suspend",
    "otp", "prize", "bitcoin", "crypto", "cash"
}

WEAPON_KEYWORDS = {
    "bomb", "gun", "weapon", "knife", "explosive",
    "attack", "slaughter", "rifle", "bullet"
}

THREAT_KEYWORDS = {
    "threat", "blackmail", "fear", "terror",
    "danger", "warning", "risk", "menace"
}

CRIME_KEYWORDS = {
    "steal", "fraud", "illegal", "criminal",
    "piracy", "smuggling", "kidnap", "theft",
    "hijack", "phishing", "scam"
}

# =====================================================
# EMAIL ANALYSIS FUNCTION
# =====================================================

def analyze_email(text):

    text = text.lower()

    words = re.findall(r'\b\w+\b', text)

    spam_score = 0

    detected_words = []

    category = "Normal"

    # Keyword Analysis
    for word in words:

        if word in SPAM_KEYWORDS:
            spam_score += 2
            category="spam"
            detected_words.append(word)

        if word in WEAPON_KEYWORDS:
            spam_score += 3
            category = "Weapon Threat"

        if word in THREAT_KEYWORDS:
            spam_score += 3
            category = "Threat Email"

        if word in CRIME_KEYWORDS:
            spam_score += 4
            category = "Cyber Crime"

    # URL Detection
    urls = re.findall(r'https?://\S+|www\.\S+', text)

    if urls:
        spam_score += 5
        category = "Phishing URL"

    # Email Detection
    emails = re.findall(r'\S+@\S+', text)

    if len(emails) > 2:
        spam_score += 2

    # Dangerous File Detection
    dangerous_files = ['.exe', '.bat', '.cmd', '.apk']

    for file in dangerous_files:
        if file in text:
            spam_score += 5
            category = "Malware Attachment"

    # Final Spam Decision
    if spam_score >= 5:
        status = "spam"
    else:
        status = "inbox"

    return {
        "status": status,
        "score": spam_score,
        "category": category,
        "detected_words": list(set(detected_words))
    }

def userlogin(request):

    if request.method == "POST":

        email = request.POST.get('email')
        password = request.POST.get('password')

        user_obj = UserRegister_Model.objects.filter(email=email).first()

        if user_obj is None:
            return render(request,'users/userlogin.html',
                          {'error':'User not registered/create your account'})

        if user_obj.password != password:
            return render(request,'users/userlogin.html',
                          {'error':'Incorrect password'})

        request.session['userid'] = user_obj.id
        return redirect('userpage')

    return render(request,'users/userlogin.html')
# =====================================================
# USER REGISTER
# =====================================================

def userregister(request):

        if request.method == "POST":

            fname = request.POST.get('fname')
            lname = request.POST.get('lname')
            email = request.POST.get('email')
            userid = request.POST.get('userid')
            password = request.POST.get('password')
            error = validate_password(password)

            if error:
                return render(
                    request,
                    'users/userregister.html',
                    {'error': error}
                )
            try:
                validate_email(email.strip())

                if UserRegister_Model.objects.filter(email=email).exists():
                    return render(request, 'users/userregister.html',
                                  {'error': 'Email already exists/user already registered'})

                if UserRegister_Model.objects.filter(userid=userid).exists():
                    return render(request, 'users/userregister.html',
                                  {'error': 'Userid already exists'})

                UserRegister_Model.objects.create(
                    fname=fname,
                    lname=lname,
                    email=email,
                    userid=userid,
                    password=password
                )

                return redirect('userlogin')

            except ValidationError as e:
                return render(
                    request,
                    'users/userregister.html',
                    {'error': str(e)}
                )

            except Exception as e:
                return render(
                    request,
                    'users/userregister.html',
                    {'error': 'Registration failed'}
                )

        return render(request, 'users/userregister.html')
# =====================================================
# GET CLIENT IP
# =====================================================

def get_client_ip(request):

    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')

    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')

    return ip

# =====================================================
# USER PAGE
# =====================================================
def userpage(request):

    uid = request.session.get('userid')
    print("SESSION DATA:", uid)

    if not uid:
        return redirect('userlogin')

    request_obj = UserRegister_Model.objects.get(id=uid)

    spam_score = 0
    category = ""
    spam_status = ""
    detected_words = []

    if request.method == "POST":

        sender_ip = get_client_ip(request)

        to1 = request.POST.get('to')
        sub = request.POST.get('subject')
        cht = request.POST.get('chat')

        attachment = request.FILES.get('attachment')
        image_attachment = request.FILES.get('image_attachment')

        result = analyze_email(cht)

        spam_status = result['status']
        category = result['category']
        spam_score = result['score']
        detected_words = result['detected_words']

        print("FILE =", attachment)
        print("IMAGE =", image_attachment)

        attachment_type = ""

        if attachment:
            attachment_type = attachment.content_type

        SendMailModel.objects.create(

            sendermail=request_obj.email,
            to=to1,
            subject=sub,
            chat=cht,
            spam=spam_status,
            category=category,
            spam_score=spam_score,
            detected_keywords=", ".join(detected_words),
            sender_ip=sender_ip,
            receiver_ip="127.0.0.1",
            attachment = attachment,
            attachment_type=attachment_type,
            image_attachment = image_attachment

        )

    return render(
        request,
        'users/userpage.html',
        {
            'obj': spam_score,
            'a': category,
            'ji': spam_status,
            'detected': detected_words,
        }
    )

# =====================================================
# VIEW NORMAL MAILS
# =====================================================

def viewmailpage(request):

    uid = request.session.get('userid')

    if not uid:
        return redirect('userlogin')

    request_obj = UserRegister_Model.objects.get(id=uid)

    obj = SendMailModel.objects.filter(
        spam__iexact='inbox',
        to__iexact=request_obj.email
    )

    return render(
        request,
        'users/viewmailpage.html',
        {'form': obj}
    )
# =====================================================
# DELETE NORMAL MAIL
# =====================================================

def deleteobj(request, pk):

    obj = get_object_or_404(SendMailModel, pk=pk)

    obj.delete()

    return redirect('viewmailpage')


# =====================================================
# SPAM PAGE
# =====================================================

def spampage(request):

    uid = request.session.get('userid')

    if not uid:
        return redirect('userlogin')

    request_obj = UserRegister_Model.objects.get(id=uid)

    obj = SendMailModel.objects.filter(
        spam='spam',
        to=request_obj.email
    )

    return render(
        request,
        'users/spampage.html',
        {'objects': obj}
    )


# =====================================================
# DELETE SPAM MAIL
# =====================================================

def spamdeleteobj(request, pk):

    obj = get_object_or_404(SendMailModel, pk=pk)

    obj.delete()

    return redirect('spampage')


# =====================================================
# MY DETAILS
# =====================================================

def mydetails(request):

    uid = request.session.get('userid')

    if not uid:
        return redirect('userlogin')

    us_id = UserRegister_Model.objects.get(id=uid)

    return render(
        request,
        'users/mydetails.html',
        {'obje': us_id}
    )


# =====================================================
# CHECK PHISHING WEBSITE
# =====================================================

def checking(request):

    uid = request.session.get('userid')

    if not uid:
        return redirect('userlogin')

    objec = UserRegister_Model.objects.get(id=uid)

    ans = ""

    if request.method == "POST":


        txt = request.POST.get("name")

        phishing_keywords = {
            'bankid',
            'apikey',
            'privateid',
            'secret',
            'cloudsecure',
            'hidedata',
            'loginverify',
            'otpverify',
            'walletsecure'
        }

        found = False

        for word in phishing_keywords:

            if word in txt.lower():
                found = True

        # URL detection
        urls = re.findall(r'https?://\S+|www\.\S+', txt)

        if found or urls:
            ans = "Phishing Detected"
        else:
            ans = "Legitimate"

        PhishingThread_Model.objects.create(
            usid=objec,
            website=txt,
            atk=ans
        )

    return render(
        request,
        'users/checking.html',
        {'ans': ans}
    )


# =====================================================
# CHECKING ATTACK
# =====================================================

def checking_attack(request):

    uid = request.session.get('userid')

    if not uid:
        return redirect('userlogin')

    objec = UserRegister_Model.objects.get(id=uid)

    uemail = objec.email

    obj = SendMailModel.objects.filter(
        Q(sendermail=uemail) | Q(to=uemail)
    )

    return render(
        request,
        'users/checking_attack.html',
        {'obj': obj}
    )


# =====================================================
# FEEDBACK
# =====================================================

def feedback(request):

    uid = request.session.get('userid')

    if not uid:
        return redirect('userlogin')

    objec = UserRegister_Model.objects.get(id=uid)

    if request.method == "POST":

        feed = request.POST.get('feedback')

        FeedbackModel.objects.create(
            username=objec,
            feedback=feed
        )

    return render(request, 'users/feedback.html')


# =====================================================
# USER LOGOUT
# =====================================================

def userlogout(request):

    request.session.flush()

    return redirect('userlogin')

#password

def validate_password(password):

    if len(password) < 8:
        return "Password must be at least 8 characters long"

    if not re.search(r'[A-Z]', password):
        return "Password must contain at least 1 uppercase letter"

    if not re.search(r'[0-9]', password):
        return "Password must contain at least 1 digit"

    if not re.search(r'[!@#$%^&*(),.?\":{}|<>]', password):
        return "Password must contain at least 1 special character"

    return None