from django.urls import path
from . import views

urlpatterns = [
    # The Homepage
    path('', views.home, name='home'),
    
    # The Scanner Actions (These names MUST match the HTML {% url 'name' %})
    path('scan/', views.scan, name='scan'),
    path('port_scan/', views.port_scan, name='port_scan'),
]
