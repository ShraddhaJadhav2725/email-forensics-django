from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import authenticate, login
from django.db.models import Count

from Users.models import UserRegister_Model, SendMailModel, FeedbackModel
from utils.validators import validate_email

# -------------------------
# ADMIN LOGIN
# -------------------------
def login_page(request):
    if request.method == "POST":

        username = request.POST.get('username')
        password = request.POST.get('password')

        # OPTIONAL: validate username if it's email format
        if "@" in username:
            try:
                validate_email(username)
            except:
                return render(request, 'admins/login_page.html',
                              {'error': 'Invalid email format'})

        user = authenticate(
            request,
            username=username,
            password=password
        )

        if user is not None and user.is_superuser:
            login(request, user)
            return redirect('adminpage')

        return render(
            request,
            'admins/login_page.html',
            {'error': 'Invalid admin credentials'}
        )
    return render(request, 'admins/login_page.html')
# -------------------------
# ADMIN PAGE (DASHBOARD)
# -------------------------
def admin_page(request):
    obj = UserRegister_Model.objects.all()
    return render(request, 'admins/admin_page.html', {'objects': obj})


# -------------------------
# ANALYSIS PAGE
# -------------------------
def analysis_page(request):
    obj = SendMailModel.objects.all()
    return render(request, 'admins/analysis_page.html', {'obj': obj})


# -------------------------
# DELETE ANALYSIS RECORD
# -------------------------
def analysisdelete(request, pk):
    obj = get_object_or_404(SendMailModel, pk=pk)
    obj.delete()
    return redirect('analysis_page')


# -------------------------
# CATEGORY ANALYSIS CHART
# -------------------------
def categoryanalysis_chart(request):
    chart = SendMailModel.objects.values('spam').annotate(dcount=Count('spam'))
    return render(request, 'admins/categoryanalysis_chart.html', {'objects': chart})


# -------------------------
# ATTACK DETAILS
# -------------------------
def attactdetails(request):
    obj = SendMailModel.objects.filter(spam="spam")
    return render(request, 'admins/attactdetails.html', {'obj': obj})


# -------------------------
# FEEDBACK PAGE
# -------------------------
def viewfeedback(request):
    obj = FeedbackModel.objects.all()
    return render(request, 'admins/viewfeedback.html', {'object': obj})