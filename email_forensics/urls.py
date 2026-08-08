"""email_forensics URL Configuration

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/2.0/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.urls import path
from django.conf import settings
from django.conf.urls.static import static

from Users import views as userview
from Admins import views as admin_views

urlpatterns = [

    # -------------------------
    # Django Admin Panel
    # -------------------------
    path('admin/', admin.site.urls),

    # -------------------------
    # USER SIDE
    # -------------------------
    path('', userview.userlogin, name='userlogin'),
    path('userregister/', userview.userregister, name='userregister'),
    path('userpage/', userview.userpage, name='userpage'),
    path('viewmailpage/', userview.viewmailpage, name='viewmailpage'),
    path('spampage/', userview.spampage, name='spampage'),
    path('mydetails/', userview.mydetails, name='mydetails'),
    path('checking/', userview.checking, name='checking'),
    path('checking_attack/', userview.checking_attack, name='checking_attack'),
    path('feedback/', userview.feedback, name='feedback'),

    # DELETE OPERATIONS
    path('deleteobj/<int:pk>/', userview.deleteobj, name='deleteobj'),
    path('spamdeleteobj/<int:pk>/', userview.spamdeleteobj, name='spamdeleteobj'),

    # -------------------------
    # ADMIN SIDE (CUSTOM)
    # -------------------------
    path('admin_login/', admin_views.login_page, name='adminlogin'),
    path('adminpage/', admin_views.admin_page, name='adminpage'),
    path('analysis_page/', admin_views.analysis_page, name='analysis_page'),
    path('admin/delete/<int:pk>/', admin_views.analysisdelete, name='analysisdelete'),
    path('categoryanalysis/', admin_views.categoryanalysis_chart, name='categoryanalysis_chart'),
    path('admin/attactdetails/', admin_views.attactdetails, name='attactdetails'),
    path('admin/viewfeedback/', admin_views.viewfeedback, name='viewfeedback'),
]

# -------------------------
# MEDIA FILES (for uploads)
# -------------------------
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)