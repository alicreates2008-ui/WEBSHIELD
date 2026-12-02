
class Settings:
    allowed_ports = {80, 443}
    max_redirects = 5
    request_timeout = 15
    max_response_bytes = 2 * 1024 * 1024
    user_agent = "WebShield-Security-Scanner/1.0"

settings = Settings()
