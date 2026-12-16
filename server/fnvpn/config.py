"""Server configuration (/etc/fnvpn/config.json)."""
import ipaddress
import json
import os
from dataclasses import dataclass, field

CONFIG_PATH = os.environ.get("FNVPN_CONFIG", "/etc/fnvpn/config.json")


@dataclass
class Config:
    realm: str = "AD.FLOYDNETGROUP.COM"
    dc_host: str = "floyddc.ad.floydnetgroup.com"
    ldap_base: str = "DC=ad,DC=floydnetgroup,DC=com"
    vpn_group_dn: str = "CN=FloydNet-VPN Users,CN=Users,DC=ad,DC=floydnetgroup,DC=com"
    tunnel_cidr: str = "10.99.0.0/24"          # .1 = this server
    lan_cidrs: list = field(default_factory=lambda: ["192.168.0.0/24"])
    dns_server: str = "192.168.0.150"
    dns_domains: list = field(default_factory=lambda: ["ad.floydnetgroup.com"])
    endpoint: str = "vpn.floydnetgroup.org:51820"   # public host:port clients dial
    listen_port: int = 51820
    auth_port: int = 8080
    session_hours: float = 12.0
    max_failures: int = 5
    lockout_minutes: int = 15
    totp_issuer: str = "FloydNet VPN"
    state_dir: str = "/var/lib/fnvpn"
    key_path: str = "/etc/fnvpn/mfa.key"
    wg_conf: str = "/etc/wireguard/wg0.conf"
    wg_interface: str = "wg0"
    # Public self-service registration (HTTPS with a self-signed cert the apps pin).
    register_port: int = 443
    register_cert: str = "/etc/fnvpn/register.crt"
    register_key: str = "/etc/fnvpn/register.key"
    server_pub: str = "/etc/fnvpn/server.pub"
    max_devices_per_user: int = 20

    @property
    def network(self):
        return ipaddress.ip_network(self.tunnel_cidr)

    @property
    def server_ip(self):
        return str(next(self.network.hosts()))

    @property
    def endpoint_host(self):
        return self.endpoint.rsplit(":", 1)[0]

    @classmethod
    def load(cls, path=None):
        path = path or CONFIG_PATH
        data = {}
        if os.path.exists(path):
            with open(path) as f:
                data = json.load(f)
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)
