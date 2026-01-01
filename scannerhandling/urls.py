from django.urls import path
from . import views

urlpatterns = [
    # The Homepage
    path('', views.home, name='home'),
    
    # The Scanner Actions (These names MUST match the HTML {% url 'name' %})
    path('scan/', views.scan, name='scan'),
    path('port_scan/', views.port_scan, name='port_scan'),
    
    # Static Pages (URLs match header.html links)
    path('about-us/', views.about_us, name='about_us'),
    path('contact-us/', views.contact_us, name='contact_us'),
    path('feedback/', views.feedback, name='feedback'),
]
