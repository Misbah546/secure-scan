from rest_framework import serializers


class URLScanRequestSerializer(serializers.Serializer):
    """Serializer for URL vulnerability scan requests"""
    url = serializers.CharField(
        required=True,
        max_length=2048,
        help_text="URL to scan (e.g., http://example.com/page.php?id=1)"
    )


class PortScanRequestSerializer(serializers.Serializer):
    """Serializer for port scan requests"""
    host = serializers.CharField(
        required=True,
        max_length=255,
        help_text="Hostname or IP address to scan"
    )


class HeadersSerializer(serializers.Serializer):
    """Serializer for HTTP headers information"""
    host = serializers.CharField()
    server = serializers.CharField()
    status = serializers.IntegerField()
    powered = serializers.CharField()
    content_type = serializers.CharField()


class PortsSerializer(serializers.Serializer):
    """Serializer for port scan results"""
    open_ports = serializers.ListField(
        child=serializers.CharField(),
        required=False
    )
    elapsed_time = serializers.CharField()


class VulnerabilitiesSerializer(serializers.Serializer):
    """Serializer for vulnerability scan results"""
    xss = serializers.CharField()
    sqli = serializers.CharField()
    js = serializers.CharField()
    rce = serializers.CharField()
    command_injection = serializers.CharField()
    directory_traversal = serializers.CharField()
    server_misconfiguration = serializers.CharField()
    ai_detection = serializers.CharField()


class ScanResultSerializer(serializers.Serializer):
    """Complete scan result serializer"""
    url = serializers.CharField()
    headers = HeadersSerializer()
    vulnerabilities = VulnerabilitiesSerializer()
    ports = PortsSerializer(required=False)
    scan_time = serializers.DateTimeField(required=False)


class HealthCheckSerializer(serializers.Serializer):
    """Health check response serializer"""
    status = serializers.CharField()
    version = serializers.CharField()
    timestamp = serializers.DateTimeField()
