from django.urls import path
from . import views

urlpatterns = [
    path('health/', views.health_check, name='api_health'),
    path('scan/', views.url_scan, name='api_scan'),
    path('port-scan/', views.port_scan, name='api_port_scan'),
]
