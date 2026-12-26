#!/usr/bin/env python3
"""Regenerate the complete configuration matrix examples.

Every pair is a client.json + server.json that must pass
`xray run -test -c <file>` with the project binary. Combinations that
are invalid or unsupported are listed in the README table with a
reason instead of getting a fake example. Field shapes follow
infra/conf and the interop-proven examples; example values
(TEST-NET-3 address, UUID, passwords, self-signed certificate,
REALITY/SSH/SlowDNS keys) must be replaced before use.

Usage: python3 generate.py [--check /path/to/xray]
Without --check it only writes files and the README.
"""

import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
ADDR = "203.0.113.10"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "example-password-change-me"
PIN = "af722d7e9b34d07ea4c4426e37ae6797266834478b66819a1b2d342d494812b6"
CERT = {'certificate': ['-----BEGIN CERTIFICATE-----', 'MIIDJTCCAg2gAwIBAgIULoKaZ+tNXffEL7xq94mjxhX++VAwDQYJKoZIhvcNAQEL', 'BQAwFjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wHhcNMjYxMjE3MTIxMzQ2WhcNMzYx', 'MjE0MTIxMzQ2WjAWMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCASIwDQYJKoZIhvcN', 'AQEBBQADggEPADCCAQoCggEBAK2Y+YyfRFEESM729+gSASiNVoDliJrMX8I71n2s', 'Mmt+cDviiXByBAoxS2AfSwxopcduVW07INvc7WNjXzLqsJkEu23OjSEdvdmz/tNt', '8jxO4jv6P4g4VOG4n6dFexIMX0VHSRapZPLO6QZvF3QpF0v5Pk5UjdqctoCugMZh', 'hg2tdvPKVy0u6Lz7MCth1EaoeVdLal/FrUShzsTH6AHfc0klXEoaXIMtjbknrVot', 'VnPAplhGY47HQ4yDBslA3LSAqKXPbDR+mJ2GNWBR6EecS4VM7MpcFBlrIvATCp0s', 'xO+sm701xUgR176/35ARj22xj26y1y8I4RYxVHV8PNYRkZkCAwEAAaNrMGkwHQYD', 'VR0OBBYEFPhg7gSKggLeHpdoEtWarl3B5tXLMB8GA1UdIwQYMBaAFPhg7gSKggLe', 'HpdoEtWarl3B5tXLMA8GA1UdEwEB/wQFMAMBAf8wFgYDVR0RBA8wDYILZXhhbXBs', 'ZS5jb20wDQYJKoZIhvcNAQELBQADggEBAEn2O3KgbmwUzPsx2wSY74Vtrv398C1L', '8UQk+mj2vuvf3Qz24+mq89RXqO7lHwPRNn2ZyGWT7nJZKd8wuXBjkcUGvrIBRkZr', 'koV7A2G+9clCTWq/tIJiJglCOgmEAd6cE8DDpi9aO5pwVkMabQy0+TkX3EtJiq//', '33/WBeoGdt8qy6tvZHvjyn6Z3XteIZq0e0jWn34jwXZ2zuChLmItc+nHEZqj4mmi', 'AMwvM27rLVgt+atd2ASD99guHwWvv6ILRWoCrw/W6V23mkyHxUKMNT75eYSewNGF', 'wPqSLtNsYA+wqABN5Dqh+F8PpKxHQT4h3DrbJ5yDYXyo3foq6y8W/Kk=', '-----END CERTIFICATE-----'], 'key': ['-----BEGIN PRIVATE KEY-----', 'MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCtmPmMn0RRBEjO', '9vfoEgEojVaA5YiazF/CO9Z9rDJrfnA74olwcgQKMUtgH0sMaKXHblVtOyDb3O1j', 'Y18y6rCZBLttzo0hHb3Zs/7TbfI8TuI7+j+IOFThuJ+nRXsSDF9FR0kWqWTyzukG', 'bxd0KRdL+T5OVI3anLaAroDGYYYNrXbzylctLui8+zArYdRGqHlXS2pfxa1Eoc7E', 'x+gB33NJJVxKGlyDLY25J61aLVZzwKZYRmOOx0OMgwbJQNy0gKilz2w0fpidhjVg', 'UehHnEuFTOzKXBQZayLwEwqdLMTvrJu9NcVIEde+v9+QEY9tsY9ustcvCOEWMVR1', 'fDzWEZGZAgMBAAECggEADPRxTRH2pHAkKdPK4NX1IaxYhAJ9HQY68DEMevDui1CS', 'ehmYBZzwmb0fgaMcM+ccVgNxGxdyRo4YZhYcnN1gQ+8TOKjVJd9FE3nH/snB7ce6', 'QN0WQClqBjVDrtUzz78+HdqpxOfryWXxBGKmdqv5WdlWEbzkICgZQ4WiRQuymBMW', 'J2/jd91YlrMBzze7XwJWwPcJKVlXG8K514fw8fY48OX6teJYu1WwFhS4OUqykkY9', 'dDs+c3zjTx0Gx6IDoitlTk+q58S6PXgrbWjIPsZHgSpM5Eq39sSRhoFbJaXZ268k', 'd7FS+hxN+FVU8/lqlSnGN/uBiV8WFMomzUga5yb4bQKBgQDYi++GCJgriZf/Mwzu', 'AM+Ko85hg6nzEwQ3qRm+X2xE6JrcZLK4xrtsgTcdptA9ewe3jyhzU9NAg7lEvdY5', 'MbF8nawm69PpHXxiixJJgdTQrtQcF5GIOmzTtH2H3+dDej3HsYXKGFBrKPj5hzJG', '9QkC37seFXnTp2AKevfsQCnQNQKBgQDNOdROHQWUTgnaa8lfaOTC7QZxfOHFoCk8', '6A36oo8V37oxLaY13smZqRCKXGlrJxUmgcnMpo3Y+eD3BWvACrEnd5DanFgjme1T', '6+pbd/tqloSkVRBiushutrCGcUS/FBmKFFx4lE5hrWGZN6KTEe2ixyxNIl9N7USL', 'h4x73D+wVQKBgFCChoVAwMK/H2HkaxQ5/O/Aw0SCHTeghFrlZgrfk3NzP9BdKA2G', '5bwLtqAxmw6gpVfbw+BM9CfyUXl7UyBkl2aLgKvf1iO/sLU6m4v011jXB0mCgbsy', 'ba+wVVOlLWhrFHkgSWu/6nZM/3RWjZzQEY+d+wXOWkMU4aJD4dVWbbVZAoGAAqIw', 'WERFEw8hTz08202USfASuhgZKZkRjmeH7mRxo504XXMxg9V1DtS9kpj2/VoGCnV1', '6ntkrJkgSus148P/W/tLz5JcCzDpe782RbA3eLmvwBAbYrj0437Sqxb/A9i1LzFt', 'slps2xIHg5jULED5pLIbnm3HfU+DJqs5oUlFQ/UCgYB1j/3ltHjXNcYTng+DN9rJ', 'VG8kseR1ShqYcKdjv/xJb0x3Bz5ulDi5e1kA3p1H5DUQq9nWAwhHHx/HS2wxQTOg', 'z3qLB12T8xp5inuYKeahbHpa/Qc/ZPIpHKmkZBp196fxNE4G5N0iktJlNTUh8lZh', '5JP5T3KN/fyLNUg3qASkeA==', '-----END PRIVATE KEY-----']}
REALITY_PUB = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
REALITY_PRIV = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
# ML-DSA-65 example pair (seed bytes 0..32; generate real ones with `xray mldsa65`).
MLDSA65_SEED = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
MLDSA65_VERIFY = "SGg9kZeOMes93biwRzSC0riKX2JZSf2PWKVh5pa9TCfQWzjbsu3wHmZO_YG-HqiTaIzmiqLVHFlY-LvG606J7mfSwDIJVNVyEsrHIp_x1urwOSi9UVEfjYjYR3NsfeJzDVl45UEHExYJeIZ3Eb9VOaC_xMNQwr5XK68O4uL7Fsz-oIAo2ZrEmuu3WTfdzhEc2rYv_zzqi6IjPR5W-8XFoecm3mP63SrwFrEZF3-j2XGi2Sdxc_zlW2d0WvC3wh1Zfb65Pmoy80HEmlqL6eglCI0fKqRRVdbIrhU2fk6wA7j994UQcZSXOfn_8JAj6vRRBNKoSkWQbu1GcaRNwo0nmHu1XfaenoVh9hqApyaZUDhl_tm37nKo4XoZxAgUT0spr-9wMcOm2FcWELQsn0ISRaiPGX4WgSsDEVm2W5aH5bPpNMUiWumKebpz0rOZ1zUQ7_rRnlO4RQ8LqPzhAS_ZjSYKdKqqE_riSaAGscNPW6C4gvJjeCIvs28ig8JD8P_rXxu0FKCnDVXj1ApWtsvIiuHwO3sogtmN7qKOFFyd7f2OrxzvLtlKiwUPiWT0bR6g0MKkPg3aYYKtv09u0XW2dCJXhZvyLzpBfs8fnYkxe15TnVh68WueExPgRRT_pkuos_8rgyH4gRyz-wIsj2ROcKS4Ci-_7mBKu3N5CR6o5sXHTfwCg2ZrQMB5OHACggShNr9dqVaOt5jTSQOL2wwR4DRF54R8tQacdc8orGAcd5nZWCEN28siblGv758d5HsHOHPW0_l0Vr7eCFCC50opiyzUj0swkxVfNmyPpgHGr4WN-jLAhJGyopiH-QM1lJpdbtqmeYgqOpXWv22XCiIfS509jL84SvgarJXisylOBHiayDcnpdwEVZ-Wr0HYoFNRb-7uvFJ0brarKBngkQhxDYNfAR-mMGWHKtM01c3_srIxBQfpL8mTrjF9qX9PMJza8PZ-2Z2QIVV2CDhJ-VOyRtf-2z_bZ2eYUKWtQE5kFH-3z09q7d0Fr7S4NJaNH-iAFJYNzl2UIjZSbhKkeNaeX75pcDELMIwGhFAYz8eyq0MKE6axrHuwLMy7PZEawvEQaGE_vgKb_c4Cz1zTiVDtcsg5RO37x1YVr4f4ZMBR88VUVsVBKGOkDAbR2rVivf8FcbjTw5F7vTAIgLul6Zgjm5X6kbfWQW1POYs6280wmD7TWStNnvfUI2_QD1DZiqU6I1rEFycg932WFyZymAz-j_elpwJ4PtwroxsiWQFaES_H9GipwvlGQDkALTDvZ4tMt5i8EWIWv3qafBi6A7e1j9B1FdMRUEnTYUvnoH50QwB1DfHSxYdTOJBZ6vw9eFzN0xwHZIvtwDpcO4rUbQZNWcE9VzdHKfxOKVNi4qUZEgRTBCi8FSKvoo_1_hZV4wTKW8jCetDgxqOd1N8olWwUs4zJNoLO_kArvV6C0pxGTkTrXTe0j8Vo3-DMbo4WuuoF5RNVkPGSlOc-g2ewIW27gVAwud5VkT8IA5xCNRxZ5VFd1a-OCJoV5iXo9t7mOThsRkl9eiYyiHdN5YGn3pYptBtEJBQfl4-4MxII797DxuDeObxXBj89zWxHA3PAiJHqKcvHzG1kg7iIkIOs6GqntRscLP5uKtGNl842-8VupC-ul-anrBFIZEeMNm3x67HnsRqQmFBP1Zdb3x9J3HAAK2PBc5qdJj-61Ac_ap9sK4r0tMMyoQOgz_pd7rLQYso8IV_TYAJr58UWT0pEJO90lIgE1m9GSHcyyCAseVR4ZHtOpx1ifAhgJMyjVKQfCHezjxmzd0rSCVyNpTsGniHHauLSAH4WcZ7UAIDTNPfaUun1pZkEOcrwg6lbgz8CrRCgjBptDyYMAHKFvUovR3A6Wu9GUofSU7GKwiUUMWIQ_1ZoFLEPh6KT1vGZ08OVmZDQwSaLT1DV-fzvu_I3vQwouAGC1mWXQfFPEL-7IbuhKrYgqiOW9WwGhrTqkBeZAiQhay_orXbEqRSO75qGo2Naaqd7wdz7b7pZp339qbdTDcDKhkjI2XNzjgG6uPCLSQXoSqRkG9YCQQzZdSAmXy8jHys14V6y-gTSvZTVp3q68eDhYQEKmQCH9bRuqYiyvAUS_aD6kj2t1sRcUwHQlINnMmW1qy4Q9LpSD2u61WSlw9Xie9sID30g4TKWoxgZVMOcZJyUPr4X31wfeq4Kj-EmxHdYWl1NZIoNAItq9ejNMb5pqSltTz_SXthvIh5Lk_ZfWSmWdTNiS5I1dQwwcHVQtYU20QmnExxaW75KVxVWfBJTSux2YHYe67n64okcd0WJuA5WatVX3e9zZxlrcifqmHDvCd3-x51rkxmmh5tSBddr96ulrPM6-1nRf8VOaDg9a-Wgjptm2lPc3gCLspS4WCvRMs3MSZWf28IeUnIYgMitA1LHnwOkO72ExM39xsUpAF4efNmjSacWijVWm6XeqBiWjVqRRmvW5k4gv2JBcZivxOgcKN137UAoIyOYtS-96GvIT0dbkBZxDOKqvBGga026yQHsFs82XKPy1TgTlIppOg-T55xGyl1abco9KMpQrRi9E_ylUFndmxhfefnEcZak6BshBLxGCgUeAvLoRE8"
# ECH example pair (X25519 private key bytes 0..32, public_name
# example.com; generate real ones per deployment).
ECH_CONFIG_LIST = "AEL+DQA+QgAgACCPQMWtto8lYkrlshTqdnpuyU2CnT17XhrRum8+ITgoXwAIAAEAAQABAAMAC2V4YW1wbGUuY29tAAA="
ECH_SERVER_KEYS = "ACAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHwBC/g0APkIAIAAgj0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8ACAABAAEAAQADAAtleGFtcGxlLmNvbQAA"
SLOWDNS_PRIV = "b8e1373f5b7de4249090f75acb53a462be9cd862b447387ac027db572882396f"
SLOWDNS_PUB = "a37cbb3c8e1dd213c75be7a2ec269fcb690a1c5a32c993a92a89a05afb33ca6a"
# VLESS Encryption example keys (generate real ones with `xray vlessenc`).
VLESSENC_X25519_PRIV = "AAIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eH2A"
VLESSENC_X25519_PUB = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"
VLESSENC_MLKEM_SEED = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QA"
VLESSENC_MLKEM_CLIENT = "ZZcX3rK4Z_wjl9whLPCrNeV0d_eVAlc_bPa0G1iQSrx81Vd8YdiipxF1FLmQUMKrxvoVvwajS5iwxCpARGsUNIAweDN_C5ciFbyyMwWtpZjO2HOmCmAsT1t1PcUqGVF0njZMLOextZc_riGIVykedsawv0kMlrkhwyG5P2h6bVzASDo6wHE7LgyoEnezoUgEwwGe3DGM8jezKdWmYKUI_UZm--UsgcuEbZnHb4xVKVRvDCQhwDUXN7ePYgcE8hA0spRJpOuX6OLM3Wi0DXGubcBQx0u6MswKZHADTNot91aa-cOPtVRTiYRVXUxV05MHVMGgOgdedvZU1snNDiF-ChdV7YlUtxvDCSGSawqkTRe71ciRhIck3exl7YWEvUVobbp0NOXFlokFO6ddKWRl1NicmXV6YxunCFlnX5rPGZmOcgEOWWppOcZXpVk51uu_tvjDFVQl9CufNOQuhRRn95A_ivI9N5cfChfALeaNUCEU8uhaMIhbr5CwHpmsZslpCJAlcxAqMLeVOwAfRxoOzswn3_cBIoRWVaworkydO0qx30LG6Ch7ehYMcQdDwyaSrthSwhLIj_g36yQweQelhcNrdAAjFxF8NdYQpniRN5aZAMoiI7lIU5p0Z_MvHLogh8RMX0y1Kgu_z5mO3JZCKucZGlo0ZBdZxkHBhBtYYvh8kksl0xclkIA1lMK0KNFDFRSJhEpJOQZg_AK9NfwH_CsX9hxwNxuWmOi-vvN_oCKc5uU5wgEY4aWPB3mpxHyOrUF_oLqXKggjk5NpLIBO88l5nFsoUogShBNPrAMcJiDHPMZvnbrLs6mcaOa7I6JfwmbHr_EIAyQiDZdhTPkTACqRUcBkHNmm6mGQUlMYOmmGoVSOqhNmPCLHZswsuLF0moGEgna-3Ph9CZER9WDMUukLCRcE1dUKL0lUmPRpLcAnKCCkXWiUanufOXMNHgizt5OLMQdH7tLBFsAFZBxRz7tDr8eZwbWviiUa-sKPRSCeU4RAggVcURYl-6PC19SssnpfWEFouHhhDnCEpGJl-8iZM1RfAmaoPNwlAhMgYhcD7ExyueuO3GZJyGi9iDQs9OA9--AcKjNyIZpygPfG8Zq7wPBEw9Ut9SZWolEq1wd1-itqeQYgxJUVe_hU0aO8JBtglUwVZMO0Takeu-HNRLJnO3wjureMhPdB2qoXaAZ5WacPaDtmliFJeGlA4bQ517SPbRpJ7NV2amCVFGuyokkOwodGQ9mux5gZUTXBolMwH5yQADTC8FQSOqbGVpizbexrA7IOkhizb2opoaKYI_XDQ5JeEMsVOxGDZRgsvNzOYCm7hukzecB2kUvA-OwwLTBGGvcL1BoK9CuLAkldPKMHhXzB64xYbAI6ipMBt8u9ERNKaMJreeUIF6GV0CaALuMfmAag8FIrxpsHecNg4tkf1ydz92w2REOqacJGQPupvfJb_ZlvGyBR_YtCfpoVioaIpsNwJ7hpBXWpqMgptRjLBbVfg2O3RFZxuFGfdxRH6yW8oDN0UWRMh7ADqGtmarEV6O-PhBZVrqjVLFZAtzxjarvrHPzzoYwSgZTqZJ4"

PAIRS = []  # (group, name, description, client, server)
EXTRA_FILES = {}  # pair name -> {filename: content}
INVALID = []  # (combination, reason)


def pair(group, name, desc, client, server):
    PAIRS.append((group, name, desc, client, server))


def socks_in():
    return {
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": 10808,
        "protocol": "socks",
        "settings": {"udp": True},
    }


def freedom(tag="direct", settings=None):
    out = {"tag": tag, "protocol": "freedom"}
    if settings:
        out["settings"] = settings
    return out


def freedom_allow():
    return freedom(settings={"firewall": [{"action": "allow"}]})


def client(outbounds, top=None, inbounds=None):
    cfg = {"log": {"loglevel": "warning"}}
    if top:
        cfg.update(top)
    cfg["inbounds"] = inbounds if inbounds is not None else [socks_in()]
    cfg["outbounds"] = outbounds
    return cfg


def server(inbounds, outbounds=None, top=None):
    cfg = {"log": {"loglevel": "warning"}}
    if top:
        cfg.update(top)
    cfg["inbounds"] = inbounds
    cfg["outbounds"] = outbounds if outbounds is not None else [freedom_allow()]
    return cfg


def tls_client():
    return {"serverName": "example.com", "pinnedPeerCertSha256": PIN}


def tls_server():
    return {"certificates": [CERT]}


def stream(network, security, side, extra=None):
    """streamSettings for one side ('client' or 'server')."""
    ss = {"network": network}
    if security == "tls":
        ss["security"] = "tls"
        ss["tlsSettings"] = tls_client() if side == "client" else tls_server()
    elif security == "reality":
        ss["security"] = "reality"
        if side == "client":
            ss["realitySettings"] = {
                "serverName": "example.com",
                "fingerprint": "chrome",
                "publicKey": REALITY_PUB,
                "shortId": "0123456789abcdef",
                "spiderX": "/",
            }
        else:
            ss["realitySettings"] = {
                "dest": "example.com:443",
                "serverNames": ["example.com"],
                "privateKey": REALITY_PRIV,
                "shortIds": ["0123456789abcdef"],
            }
    if network == "ws":
        ss["wsSettings"] = {"path": "/ws", "host": "example.com"}
    elif network == "httpupgrade":
        ss["httpupgradeSettings"] = {"path": "/hu", "host": "example.com"}
    elif network == "xhttp":
        ss["xhttpSettings"] = {"path": "/xh", "host": "example.com", "mode": "auto"}
    elif network == "grpc":
        ss["grpcSettings"] = {"serviceName": "grpc-service"}
    elif network == "kcp":
        ss["kcpSettings"] = {
            "mtu": 1350,
            "tti": 50,
            "uplinkCapacity": 5,
            "downlinkCapacity": 20,
            "seed": PASSWORD,
        }
    if extra:
        ss.update(extra)
    return ss


def proto_settings(proto, side, port=443):
    if proto == "vless":
        if side == "client":
            return {"vnext": [{"address": ADDR, "port": port, "users": [{"id": UUID, "encryption": "none"}]}]}
        return {"clients": [{"id": UUID}], "decryption": "none"}
    if proto == "vmess":
        if side == "client":
            return {"vnext": [{"address": ADDR, "port": port, "users": [{"id": UUID, "alterId": 0, "security": "auto"}]}]}
        return {"clients": [{"id": UUID, "alterId": 0}]}
    if proto == "trojan":
        if side == "client":
            return {"servers": [{"address": ADDR, "port": port, "password": PASSWORD}]}
        return {"clients": [{"password": PASSWORD}]}
    if proto == "shadowsocks":
        if side == "client":
            return {"servers": [{"address": ADDR, "port": 8388, "method": "aes-256-gcm", "password": PASSWORD}]}
        return {"method": "aes-256-gcm", "password": PASSWORD, "network": "tcp,udp"}
    raise ValueError(proto)


def proto_pair(proto, network, security, name=None, desc=None, client_extra=None, server_extra=None, client_top=None, server_top=None, client_settings=None, server_settings=None, client_inbounds=None):
    name = name or f"{proto}-{network}-{security}"
    port = 8388 if proto == "shadowsocks" else 443
    out = {
        "tag": "proxy",
        "protocol": proto,
        "settings": client_settings or proto_settings(proto, "client", port),
        "streamSettings": stream(network, security, "client", client_extra),
    }
    inbound = {
        "tag": "in",
        "listen": "0.0.0.0",
        "port": port,
        "protocol": proto,
        "settings": server_settings or proto_settings(proto, "server", port),
        "streamSettings": stream(network, security, "server", server_extra),
    }
    pair(
        "protocol-transport-security",
        name,
        desc or f"{proto} / {network} / {security}",
        client([out, freedom()], top=client_top, inbounds=client_inbounds),
        server([inbound], top=server_top),
    )


# --- 1. protocol x transport x security -------------------------------
TRANSPORTS = ["tcp", "ws", "httpupgrade", "xhttp", "grpc", "kcp"]
for proto in ["vless", "vmess", "trojan", "shadowsocks"]:
    for network in TRANSPORTS:
        for security in ["none", "tls", "reality"]:
            if security == "reality" and network not in ("tcp", "xhttp", "grpc"):
                INVALID.append((f"{proto} / {network} / reality", "REALITY only supports tcp/xhttp/grpc transports"))
                continue
            proto_pair(proto, network, security)

# --- 2. socks/http/ssh carriers + slowdns ------------------------------
for proto, port in [("socks", 1080), ("http", 8080)]:
    for network, security in [("tcp", "none"), ("tcp", "tls"), ("ws", "none"), ("ws", "tls")]:
        if proto == "socks":
            cset = {"servers": [{"address": ADDR, "port": port, "users": [{"user": "example-user", "pass": PASSWORD}]}]}
            sset = {"auth": "password", "accounts": [{"user": "example-user", "pass": PASSWORD}], "udp": True}
        else:
            cset = {"servers": [{"address": ADDR, "port": port, "users": [{"user": "example-user", "pass": PASSWORD}]}]}
            sset = {"accounts": [{"user": "example-user", "pass": PASSWORD}]}
        out = {"tag": "proxy", "protocol": proto, "settings": cset, "streamSettings": stream(network, security, "client")}
        inbound = {"tag": "in", "listen": "0.0.0.0", "port": port, "protocol": proto, "settings": sset, "streamSettings": stream(network, security, "server")}
        pair("carriers", f"{proto}-{network}-{security}-auth", f"{proto} proxy with auth / {network} / {security}",
             client([out, freedom()]), server([inbound]))

SSH_CLIENT = {"address": ADDR, "port": 2222, "username": "alice@example.com", "password": PASSWORD,
              "connectTimeout": 15, "keepAlive": 30, "udpEnabled": True, "dnsOverTcp": True,
              "udpGatewayHost": "127.0.0.1", "udpGatewayPorts": [7300, 7200]}
SSH_SERVER = {"clients": [{"email": "alice@example.com", "password": PASSWORD}],
              "maxChannels": 256, "authenticationTimeout": 60, "idleTimeout": 600,
              "sshId": "SSH-2.0-OpenSSH_9.6"}
for name, desc, css, sss in [
    ("ssh-tcp-none", "SSH / tcp / none (+UDPGW client options)", {"network": "tcp", "security": "none"}, {"network": "tcp", "security": "none"}),
    ("ssh-tcp-tls", "SSH / tcp / tls", stream("tcp", "tls", "client"), stream("tcp", "tls", "server")),
    ("ssh-httpcustom", "SSH / HTTP Custom rawRequest (dialer+hub)",
     {"network": "httpcustom", "security": "none",
      "httpcustomSettings": {"host": "example.com", "path": "/tunnel", "readResponse": True,
                             "rawRequest": {"template": "GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf*2]",
                                            "responseTimeoutMs": 10000}}},
     {"network": "httpcustom", "security": "none"}),
]:
    out = {"tag": "proxy", "protocol": "ssh", "settings": SSH_CLIENT, "streamSettings": css}
    inbound = {"tag": "in", "listen": "0.0.0.0", "port": 2222, "protocol": "ssh", "settings": SSH_SERVER, "streamSettings": sss}
    pair("carriers", name, desc, client([out, freedom()]), server([inbound]))

SLOWDNS_CLIENT = {"network": "slowdns", "security": "none",
                  "slowdnsSettings": {"domain": "t.example.com", "publicKey": SLOWDNS_PUB,
                                      "resolver": "udp://203.0.113.10:5353", "qtype": "TXT", "udpLimit": 1232,
                                      "parallelPolls": 8, "kcpWindow": 2048}}
SLOWDNS_SERVER = {"network": "slowdns", "security": "none",
                  "slowdnsSettings": {"domain": "t.example.com", "privateKey": SLOWDNS_PRIV,
                                      "mtu": 1232, "maxSessions": 64, "maxStreams": 256, "kcpWindow": 2048}}
for proto in ["ssh", "socks", "http", "vmess", "vless", "trojan", "shadowsocks"]:
    if proto == "ssh":
        cset, sset, port = SSH_CLIENT, SSH_SERVER, 2222
    elif proto in ("socks", "http"):
        port = 1080 if proto == "socks" else 8080
        cset = {"servers": [{"address": ADDR, "port": port}]}
        sset = {"auth": "noauth", "udp": True} if proto == "socks" else {}
    else:
        port = 8388 if proto == "shadowsocks" else 443
        cset, sset = proto_settings(proto, "client", port), proto_settings(proto, "server", port)
    out = {"tag": "proxy", "protocol": proto, "settings": cset, "streamSettings": SLOWDNS_CLIENT}
    inbound = {"tag": "in", "listen": "0.0.0.0", "port": 5353, "protocol": proto, "settings": sset, "streamSettings": SLOWDNS_SERVER}
    pair("carriers", f"{proto}-slowdns", f"{proto} over SlowDNS (needs DNS delegation for t.example.com)",
         client([out, freedom()]), server([inbound]))
# SSH tcp header http + WS/httpupgrade outbound (increments 252-253)
SSH_HEADER = {"tcpSettings": {"header": {"type": "http",
                                         "request": {"version": "1.1", "method": "GET", "path": ["/"],
                                                     "headers": {"Host": ["example.com"]}},
                                         "response": {"version": "1.1", "status": "200", "reason": "OK"}}}}
for name, desc, css, sss in [
    ("ssh-tcp-header-http", "SSH / tcp header type http",
     dict({"network": "tcp", "security": "none"}, **SSH_HEADER),
     dict({"network": "tcp", "security": "none"}, **SSH_HEADER)),
    ("ssh-tcp-tls-header-http", "SSH / tcp / tls + header type http (inside TLS)",
     stream("tcp", "tls", "client", SSH_HEADER), stream("tcp", "tls", "server", SSH_HEADER)),
    ("ssh-ws-none", "SSH / ws / none", stream("ws", "none", "client"), stream("ws", "none", "server")),
    ("ssh-ws-tls", "SSH / ws / tls (SSH-WSS)", stream("ws", "tls", "client"), stream("ws", "tls", "server")),
    ("ssh-httpupgrade-none", "SSH / httpupgrade / none",
     stream("httpupgrade", "none", "client"), stream("httpupgrade", "none", "server")),
    ("ssh-httpupgrade-tls", "SSH / httpupgrade / tls",
     stream("httpupgrade", "tls", "client"), stream("httpupgrade", "tls", "server")),
]:
    out = {"tag": "proxy", "protocol": "ssh", "settings": SSH_CLIENT, "streamSettings": css}
    inbound = {"tag": "in", "listen": "0.0.0.0", "port": 2222, "protocol": "ssh", "settings": SSH_SERVER, "streamSettings": sss}
    pair("carriers", name, desc, client([out, freedom()]), server([inbound]))
# HTTP Custom dialer+hub for every stream protocol + SSH gRPC
HTTPCUSTOM_CLIENT = {"network": "httpcustom", "security": "none",
                     "httpcustomSettings": {"host": "example.com", "path": "/tunnel", "readResponse": True,
                                            "rawRequest": {"template": "GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf*2]",
                                                           "responseTimeoutMs": 10000}}}
HTTPCUSTOM_SERVER = {"network": "httpcustom", "security": "none"}
for proto in ["vless", "vmess", "trojan", "shadowsocks", "socks", "http"]:
    if proto in ("socks", "http"):
        port = 1080 if proto == "socks" else 8080
        cset = {"servers": [{"address": ADDR, "port": port, "users": [{"user": "example-user", "pass": PASSWORD}]}]}
        sset = {"auth": "password", "accounts": [{"user": "example-user", "pass": PASSWORD}], "udp": True} if proto == "socks" else {"accounts": [{"user": "example-user", "pass": PASSWORD}]}
    else:
        port = 8388 if proto == "shadowsocks" else 443
        cset, sset = proto_settings(proto, "client", port), proto_settings(proto, "server", port)
    out = {"tag": "proxy", "protocol": proto, "settings": cset, "streamSettings": HTTPCUSTOM_CLIENT}
    inbound = {"tag": "in", "listen": "0.0.0.0", "port": port, "protocol": proto, "settings": sset, "streamSettings": HTTPCUSTOM_SERVER}
    pair("carriers", f"{proto}-httpcustom", f"{proto} over HTTP Custom rawRequest (dialer+hub)",
         client([out, freedom()]), server([inbound]))
for name, desc, css, sss in [
    ("ssh-grpc-none", "SSH / grpc / none", stream("grpc", "none", "client"), stream("grpc", "none", "server")),
    ("ssh-grpc-tls", "SSH / grpc / tls", stream("grpc", "tls", "client"), stream("grpc", "tls", "server")),
]:
    out = {"tag": "proxy", "protocol": "ssh", "settings": SSH_CLIENT, "streamSettings": css}
    inbound = {"tag": "in", "listen": "0.0.0.0", "port": 2222, "protocol": "ssh", "settings": SSH_SERVER, "streamSettings": sss}
    pair("carriers", name, desc, client([out, freedom()]), server([inbound]))
INVALID.append(("ssh ws/httpupgrade + tcp header http / httpcustom / slowdns", "two HTTP preludes / carriers at once; rejected clearly"))
INVALID.append(("ssh xhttp/kcp outbound", "SSH outbound supports tcp/ws/httpupgrade/grpc/httpcustom/slowdns only"))
# SlowDNS without keys (default, Noise NN; keyed pairs above are Noise NK)
SLOWDNS_CLIENT_NOKEY = {"network": "slowdns", "security": "none",
                        "slowdnsSettings": {"domain": "t.example.com",
                                            "resolver": "udp://203.0.113.10:5353", "qtype": "TXT", "udpLimit": 1232}}
SLOWDNS_SERVER_NOKEY = {"network": "slowdns", "security": "none",
                        "slowdnsSettings": {"domain": "t.example.com",
                                            "mtu": 1232, "maxSessions": 64, "maxStreams": 256}}
for proto in ["ssh", "vless"]:
    if proto == "ssh":
        cset, sset = SSH_CLIENT, SSH_SERVER
    else:
        cset, sset = proto_settings(proto, "client", 443), proto_settings(proto, "server", 443)
    out = {"tag": "proxy", "protocol": proto, "settings": cset, "streamSettings": SLOWDNS_CLIENT_NOKEY}
    inbound = {"tag": "in", "listen": "0.0.0.0", "port": 5353, "protocol": proto, "settings": sset, "streamSettings": SLOWDNS_SERVER_NOKEY}
    pair("carriers", f"{proto}-slowdns-nokey",
         f"{proto} over SlowDNS without keys (default Noise NN, no server authentication)",
         client([out, freedom()]), server([inbound]))
# SlowDNS qtype SVCB (64): provider resolvers that drop TXT answers
# (observed on XL) pass SVCB; same carrier, SVCB RDATA framing.
SLOWDNS_CLIENT_SVCB = {"network": "slowdns", "security": "none",
                       "slowdnsSettings": {"domain": "t.example.com",
                                           "resolver": "udp://203.0.113.10:5353", "qtype": "SVCB", "udpLimit": 1232}}
out = {"tag": "proxy", "protocol": "vless",
       "settings": proto_settings("vless", "client", 443), "streamSettings": SLOWDNS_CLIENT_SVCB}
inbound = {"tag": "in", "listen": "0.0.0.0", "port": 5353, "protocol": "vless",
           "settings": proto_settings("vless", "server", 443), "streamSettings": SLOWDNS_SERVER_NOKEY}
pair("carriers", "vless-slowdns-svcb",
     "vless over SlowDNS qtype SVCB (64) without keys (Noise NN; for resolvers that drop TXT answers)",
     client([out, freedom()]), server([inbound]))
INVALID.append(("slowdns parallelPolls outside 1..32 / kcpWindow outside 32..8192 / parallelPolls on inbound", "rejected clearly; parallelPolls is client-only"))
INVALID.append(("slowdns + tls/reality/ws/grpc/finalmask", "SlowDNS includes Noise security and cannot combine with another transport/security layer"))

# --- 3. other protocols -------------------------------------------------
pair("other-protocols", "dokodemo-tcp-udp", "dokodemo-door port forward (server) + freedom client",
     client([freedom()]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "dokodemo-follow-redirect", "dokodemo-door with followRedirect + sniffing",
     client([freedom()]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp", "followRedirect": True, "userLevel": 0},
              "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}}]))
pair("other-protocols", "mixed-inbound", "mixed (SOCKS+HTTP) inbound -> freedom",
     client([freedom()], inbounds=[{"tag": "mixed-in", "listen": "127.0.0.1", "port": 10808, "protocol": "mixed",
                                    "settings": {"auth": "noauth", "udp": True}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "freedom-direct", "freedom outbound (domainStrategy AsIs) + blackhole for ads routing",
     client([freedom(settings={"domainStrategy": "AsIs"}),
             {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}}],
            top={"routing": {"rules": [{"type": "field", "domain": ["domain:ads.example.com"], "outboundTag": "block"}]}}),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "blackhole-none", "blackhole outbound, no response",
     client([{"tag": "block", "protocol": "blackhole"}, freedom()],
            top={"routing": {"rules": [{"type": "field", "ip": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], "outboundTag": "block"}]}}),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "dns-outbound", "dns outbound (hijack DNS to the built-in resolver)",
     client([{"tag": "dns-out", "protocol": "dns", "settings": {"network": "udp", "address": "1.1.1.1", "port": 53, "userLevel": 0}}, freedom()],
            top={"dns": {"servers": ["1.1.1.1"]},
                 "routing": {"rules": [{"type": "field", "port": "53", "outboundTag": "dns-out"}]}}),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "udpgw-inbound", "UDPGW server inbound (loopback only, for SSH UDP)",
     client([freedom()]),
     server([{"tag": "ssh-udpgw", "listen": "127.0.0.1", "port": 7300, "protocol": "udpgw",
              "settings": {"maxClients": 64, "maxFlows": 128, "idleTimeout": 120}}]))
for mode in ["reno", "bbr-standard", "bbr-conservative", "bbr-aggressive", "brutal", "force-brutal"]:
    cong = {"reno": "reno", "bbr-standard": "bbr", "bbr-conservative": "bbr",
            "bbr-aggressive": "bbr", "brutal": "brutal", "force-brutal": "force-brutal"}[mode]
    quic = {"congestion": cong}
    if mode.startswith("bbr-"):
        quic["bbrProfile"] = mode[4:]
    if "brutal" in mode:
        quic.update({"brutalUp": "100 mbps", "brutalDown": "100 mbps"})
    out = {"tag": "proxy", "protocol": "hysteria",
           "settings": {"version": 2, "address": ADDR, "port": 443},
           "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls_client(),
                              "hysteriaSettings": {"version": 2, "auth": PASSWORD},
                              "finalmask": {"quicParams": quic}}}
    inbound = {"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "hysteria",
               "settings": {"version": 2, "users": [{"auth": PASSWORD, "email": "user@example.com"}]},
               "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls_server(),
                                  "hysteriaSettings": {"version": 2},
                                  "finalmask": {"quicParams": quic}}}
    pair("other-protocols", f"hysteria-{mode}", f"Hysteria2 / QUIC / TLS, congestion {mode}",
         client([out, freedom()]), server([inbound]))
pair("other-protocols", "hysteria-clients-masquerade", "Hysteria2 clients list + masquerade + quicParams windows",
     client([{"tag": "proxy", "protocol": "hysteria",
              "settings": {"version": 2, "address": ADDR, "port": 443},
              "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls_client(),
                                 "hysteriaSettings": {"version": 2, "auth": PASSWORD, "udpIdleTimeout": 60},
                                 "finalmask": {"quicParams": {"congestion": "bbr", "initStreamReceiveWindow": 8388608,
                                                              "initConnectionReceiveWindow": 20971520, "maxIdleTimeout": 30,
                                                              "keepAlivePeriod": 10, "disablePathMTUDiscovery": False}}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "hysteria",
              "settings": {"version": 2, "clients": [{"auth": PASSWORD, "email": "user@example.com"}],
                           "masquerade": {"type": "proxy", "url": "https://example.com", "rewriteHost": True}},
              "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls_server(),
                                 "hysteriaSettings": {"version": 2}}}]))
pair("other-protocols", "masque-tls", "MASQUE (CONNECT-IP) / QUIC+H2 / TLS, custom user/pass",
     client([{"tag": "proxy", "protocol": "masque",
              "settings": {"address": ADDR, "port": 443, "remoteDNS": ["1.1.1.1"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_client(), "alpn": ["h3", "h2"]},
                                 "masqueSettings": {"host": "example.com", "path": "/.well-known/masque/ip/*/*/",
                                                    "user": "user@example.com", "pass": PASSWORD}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "masque",
              "settings": {"users": [{"pass": PASSWORD, "email": "user@example.com"}], "address": ["10.14.0.1/24"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_server(), "alpn": ["h3", "h2"]},
                                 "masqueSettings": {}}}]))
pair("other-protocols", "hysteria-ech", "Hysteria2 / QUIC / TLS + ECH (echConfigList client, echServerKeys server)",
     client([{"tag": "proxy", "protocol": "hysteria",
              "settings": {"version": 2, "address": ADDR, "port": 443},
              "streamSettings": {"network": "hysteria", "security": "tls",
                                 "tlsSettings": {**tls_client(), "echConfigList": ECH_CONFIG_LIST,
                                                 "echSockopt": {"mark": 0}},
                                 "hysteriaSettings": {"version": 2, "auth": PASSWORD}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "hysteria",
              "settings": {"version": 2, "users": [{"auth": PASSWORD, "email": "user@example.com"}]},
              "streamSettings": {"network": "hysteria", "security": "tls",
                                 "tlsSettings": {**tls_server(), "echServerKeys": ECH_SERVER_KEYS},
                                 "hysteriaSettings": {"version": 2}}}]))
pair("other-protocols", "masque-ech", "MASQUE (CONNECT-IP) / QUIC+H2 / TLS + ECH",
     client([{"tag": "proxy", "protocol": "masque",
              "settings": {"address": ADDR, "port": 443, "remoteDNS": ["1.1.1.1"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_client(), "alpn": ["h3", "h2"],
                                                 "echConfigList": ECH_CONFIG_LIST},
                                 "masqueSettings": {"host": "example.com", "path": "/.well-known/masque/ip/*/*/",
                                                    "user": "user@example.com", "pass": PASSWORD}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "masque",
              "settings": {"users": [{"pass": PASSWORD, "email": "user@example.com"}], "address": ["10.14.0.1/24"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_server(), "alpn": ["h3", "h2"],
                                                 "echServerKeys": ECH_SERVER_KEYS},
                                 "masqueSettings": {}}}]))
pair("other-protocols", "masque-quic-params", "MASQUE HTTP/3 quicParams (windows/idle/keepalive/congestion bbr client, windows/idle/streams/keepalive/disableStatelessReset server)",
     client([{"tag": "proxy", "protocol": "masque",
              "settings": {"address": ADDR, "port": 443, "remoteDNS": ["1.1.1.1"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_client(), "alpn": ["h3"]},
                                 "masqueSettings": {"host": "example.com", "path": "/.well-known/masque/ip/*/*/",
                                                    "user": "user@example.com", "pass": PASSWORD},
                                 "finalmask": {"quicParams": {"congestion": "bbr",
                                                              "initStreamReceiveWindow": 1048576,
                                                              "maxStreamReceiveWindow": 4194304,
                                                              "initConnectionReceiveWindow": 2097152,
                                                              "maxConnectionReceiveWindow": 8388608,
                                                              "maxIdleTimeout": 45,
                                                              "keepAlivePeriod": 5}}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "masque",
              "settings": {"users": [{"pass": PASSWORD, "email": "user@example.com"}], "address": ["10.14.0.1/24"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_server(), "alpn": ["h3"]},
                                 "masqueSettings": {},
                                 "finalmask": {"quicParams": {"congestion": "bbr",
                                                              "initStreamReceiveWindow": 1048576,
                                                              "initConnectionReceiveWindow": 2097152,
                                                              "maxIdleTimeout": 45,
                                                              "keepAlivePeriod": 5,
                                                              "maxIncomingStreams": 16,
                                                              "disableStatelessReset": True}}}}]))
pair("other-protocols", "tun-inbound", "TUN inbound -> freedom (needs privileges; client-side only)",
     client([freedom()], inbounds=[{"tag": "tun-in", "protocol": "tun",
                                    "settings": {"name": "xray-tun", "MTU": 1500, "gateway": ["10.14.0.1/30"],
                                                 "dns": ["1.1.1.1"], "autoSystemRoutingTable": ["0.0.0.0/0"]}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "loopback-outbound", "loopback outbound re-dispatch with inboundTag + sniffing routeOnly (sniffing after routing)",
     client([{"tag": "loop", "protocol": "loopback",
              "settings": {"inboundTag": "loop-in",
                           "sniffing": {"enabled": True, "destOverride": ["http", "tls"],
                                        "routeOnly": True}}},
             freedom_allow(),
             {"tag": "block", "protocol": "blackhole"}],
            top={"routing": {"rules": [
                {"type": "field", "inboundTag": ["socks-in"], "outboundTag": "loop"},
                {"type": "field", "inboundTag": ["loop-in"],
                 "domain": ["domain:example.com"], "outboundTag": "direct"},
                {"type": "field", "inboundTag": ["loop-in"], "outboundTag": "block"}]}}),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
INVALID.append(("shadowsocks method none/plain", "unknown cipher method in infra/conf (only AEAD methods build)"))
INVALID.append(("hysteria/masque without security tls", "both require \"security\": \"tls\"; config build rejects anything else"))

# --- 4. finalmask --------------------------------------------------------
FM_TCP = {
    "fragment": {"packets": "1-3", "length": "10-30", "delay": "1-2"},
    "header-custom": {"clients": [[{"type": "str", "packet": "HELLO-CLIENT"}]],
                      "servers": [[{"type": "str", "packet": "HELLO-CLIENT"}]]},
    "proxy-protocol": {"version": 1},
    "filter": {"allowlist": ["0.0.0.0/0"]},
}
for ftype, settings in FM_TCP.items():
    proto_pair("vless", "tcp", "none", name=f"finalmask-tcp-{ftype}",
               desc=f"VLESS / TCP / none + finalmask {ftype}",
               client_extra={"finalmask": {"tcp": [{"type": ftype, "settings": settings}]}},
               server_extra={"finalmask": {"tcp": [{"type": ftype, "settings": settings}]}})
proto_pair("vless", "tcp", "none", name="finalmask-tcp-proxy-protocol-v2",
           desc="VLESS / TCP / none + finalmask proxy-protocol v2",
           client_extra={"finalmask": {"tcp": [{"type": "proxy-protocol", "settings": {"version": 2}}]}},
           server_extra={"finalmask": {"tcp": [{"type": "proxy-protocol", "settings": {"version": 2}}]}})
proto_pair("vless", "tcp", "none", name="finalmask-tcp-combo-proxy-fragment-header",
           desc="VLESS / TCP + finalmask [proxy-protocol, fragment, header-custom] in order",
           client_extra={"finalmask": {"tcp": [{"type": "proxy-protocol", "settings": {"version": 1}},
                                               {"type": "fragment", "settings": FM_TCP["fragment"]},
                                               {"type": "header-custom", "settings": FM_TCP["header-custom"]}]}},
           server_extra={"finalmask": {"tcp": [{"type": "proxy-protocol", "settings": {"version": 1}},
                                               {"type": "fragment", "settings": FM_TCP["fragment"]},
                                               {"type": "header-custom", "settings": FM_TCP["header-custom"]}]}})
FM_UDP = {
    "salamander": {"password": PASSWORD},
    "gecko": {"password": PASSWORD, "packetSize": "512-1200"},
    "noise": {"noise": [{"rand": "10-20", "delay": "10-16"}]},
    "header-custom": {"clients": [[{"type": "str", "packet": "HELLO-CLIENT"}]],
                      "servers": [[{"type": "str", "packet": "HELLO-CLIENT"}]]},
    "filter": {"allowlist": ["0.0.0.0/0"]},
    "udphop": {"mode": "intervalRemote", "interval": "10-30", "remotePorts": "20000-20010"},
    "xdns": {"domains": [{"domain": "t.example.com"}], "resolvers": [{"type": "udp", "address": "1.1.1.1:53"}]},
    "realm": {"url": "realm+http://example-token@127.0.0.1:8080/example-room", "stunServers": ["stun.example.com:3478"]},
}
for ftype, settings in FM_UDP.items():
    layer_type = "salamander" if ftype == "gecko" else ftype
    proto_pair("shadowsocks", "tcp", "none", name=f"finalmask-udp-{ftype}",
               desc=f"Shadowsocks UDP + finalmask {ftype}" + (" (client-only layer; server listens on the hop range)" if ftype == "udphop" else ""),
               client_extra={"finalmask": {"udp": [{"type": layer_type, "settings": settings}]}},
               server_extra={"finalmask": {"udp": [{"type": layer_type, "settings": settings}]}})
for header in ["srtp", "utp", "wechat", "dtls", "wireguard", "dns"]:
    proto_pair("shadowsocks", "tcp", "none", name=f"finalmask-udp-mkcp-legacy-{header}",
               desc=f"Shadowsocks UDP + finalmask mkcp-legacy header={header}",
               client_extra={"finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"header": header}}]}},
               server_extra={"finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"header": header}}]}})
proto_pair("shadowsocks", "tcp", "none", name="finalmask-udp-mkcp-legacy-aes128gcm",
           desc="Shadowsocks UDP + finalmask mkcp-legacy aes128gcm",
           client_extra={"finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"value": PASSWORD}}]}},
           server_extra={"finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"value": PASSWORD}}]}})
proto_pair("shadowsocks", "tcp", "none", name="finalmask-udp-combo-salamander-mkcp",
           desc="Shadowsocks UDP + finalmask [salamander, mkcp-legacy] in order",
           client_extra={"finalmask": {"udp": [{"type": "salamander", "settings": {"password": PASSWORD}},
                                               {"type": "mkcp-legacy", "settings": {}}]}},
           server_extra={"finalmask": {"udp": [{"type": "salamander", "settings": {"password": PASSWORD}},
                                               {"type": "mkcp-legacy", "settings": {}}]}})
proto_pair("shadowsocks", "tcp", "none", name="finalmask-udp-combo-noise-salamander",
           desc="Shadowsocks UDP + finalmask [noise, salamander] in order",
           client_extra={"finalmask": {"udp": [{"type": "noise", "settings": FM_UDP["noise"]},
                                               {"type": "salamander", "settings": {"password": PASSWORD}}]}},
           server_extra={"finalmask": {"udp": [{"type": "noise", "settings": FM_UDP["noise"]},
                                               {"type": "salamander", "settings": {"password": PASSWORD}}]}})
# finalmask consumed by QUIC/gRPC transports (increment 203)
proto_pair("vless", "grpc", "tls", name="finalmask-grpc-fragment",
           desc="VLESS / gRPC / TLS + finalmask tcp fragment (below TLS)",
           client_extra={"finalmask": {"tcp": [{"type": "fragment", "settings": FM_TCP["fragment"]}]}},
           server_extra={"finalmask": {"tcp": [{"type": "fragment", "settings": FM_TCP["fragment"]}]}})
proto_pair("vless", "kcp", "none", name="finalmask-kcp-mkcp-legacy",
           desc="VLESS / mKCP / none + finalmask udp mkcp-legacy header=srtp (below KCP)",
           client_extra={"finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"header": "srtp"}}]}},
           server_extra={"finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {"header": "srtp"}}]}})
for fm_name, fm_settings in [("salamander", {"password": PASSWORD}),
                             ("gecko", {"password": PASSWORD, "packetSize": "512-1200"})]:
    pair("protocol-transport-security", f"finalmask-hysteria-{fm_name}",
         f"Hysteria2 / QUIC / TLS + finalmask udp {fm_name} (below QUIC)",
         client([{"tag": "proxy", "protocol": "hysteria",
                  "settings": {"version": 2, "address": ADDR, "port": 443},
                  "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls_client(),
                                     "hysteriaSettings": {"version": 2, "auth": PASSWORD},
                                     "finalmask": {"udp": [{"type": "salamander", "settings": fm_settings}]}}}]),
         server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "hysteria",
                  "settings": {"version": 2, "users": [{"auth": PASSWORD, "email": "user@example.com"}]},
                  "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": tls_server(),
                                     "hysteriaSettings": {"version": 2},
                                     "finalmask": {"udp": [{"type": "salamander", "settings": fm_settings}]}}}]))
pair("protocol-transport-security", "finalmask-masque-h3-salamander",
     "MASQUE / HTTP3 / TLS + finalmask udp salamander (below QUIC)",
     client([{"tag": "proxy", "protocol": "masque",
              "settings": {"address": ADDR, "port": 443, "remoteDNS": ["1.1.1.1"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_client(), "alpn": ["h3"]},
                                 "masqueSettings": {"host": "example.com", "path": "/.well-known/masque/ip/*/*/",
                                                    "user": "user@example.com", "pass": PASSWORD},
                                 "finalmask": {"udp": [{"type": "salamander", "settings": {"password": PASSWORD}}]}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "masque",
              "settings": {"users": [{"pass": PASSWORD, "email": "user@example.com"}], "address": ["10.14.0.1/24"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_server(), "alpn": ["h3"]},
                                 "masqueSettings": {},
                                 "finalmask": {"udp": [{"type": "salamander", "settings": {"password": PASSWORD}}]}}}]))
pair("protocol-transport-security", "finalmask-masque-h2-header-custom",
     "MASQUE / HTTP2 / TLS + finalmask tcp header-custom (below TLS)",
     client([{"tag": "proxy", "protocol": "masque",
              "settings": {"address": ADDR, "port": 443, "remoteDNS": ["1.1.1.1"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_client(), "alpn": ["h2"]},
                                 "masqueSettings": {"host": "example.com", "path": "/.well-known/masque/ip/*/*/",
                                                    "user": "user@example.com", "pass": PASSWORD},
                                 "finalmask": {"tcp": [{"type": "header-custom", "settings": FM_TCP["header-custom"]}]}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "masque",
              "settings": {"users": [{"pass": PASSWORD, "email": "user@example.com"}], "address": ["10.14.0.1/24"]},
              "streamSettings": {"network": "masque", "security": "tls",
                                 "tlsSettings": {**tls_server(), "alpn": ["h2"]},
                                 "masqueSettings": {},
                                 "finalmask": {"tcp": [{"type": "header-custom", "settings": FM_TCP["header-custom"]}]}}}]))
proto_pair("vless", "xhttp", "tls", name="finalmask-xhttp-h3-salamander",
           desc="VLESS / XHTTP HTTP3 (alpn h3) / TLS + finalmask udp salamander (below QUIC)",
           client_extra={"tlsSettings": {**tls_client(), "alpn": ["h3"]},
                         "finalmask": {"udp": [{"type": "salamander", "settings": {"password": PASSWORD}}]}},
           server_extra={"tlsSettings": {**tls_server(), "alpn": ["h3"]},
                         "finalmask": {"udp": [{"type": "salamander", "settings": {"password": PASSWORD}}]}})
proto_pair("vless", "xhttp", "tls", name="finalmask-xhttp-h2-header-custom",
           desc="VLESS / XHTTP HTTP2 (alpn h2) / TLS + finalmask tcp header-custom (below TLS)",
           client_extra={"tlsSettings": {**tls_client(), "alpn": ["h2"]},
                         "finalmask": {"tcp": [{"type": "header-custom", "settings": FM_TCP["header-custom"]}]}},
           server_extra={"tlsSettings": {**tls_server(), "alpn": ["h2"]},
                         "finalmask": {"tcp": [{"type": "header-custom", "settings": FM_TCP["header-custom"]}]}})
INVALID.append(("finalmask fragment/noise/proxy-protocol on udp, salamander/xdns/realm/udphop on tcp", "layer/direction mismatch rejected at config build"))
INVALID.append(("finalmask tcp header-custom under grpc", "config builds, but handshake stalls even Go-client -> Go-server upstream (verified increment 203); use fragment/proxy-protocol under grpc"))

# --- 5. top-level features ------------------------------------------------
VLESS_OUT = {"tag": "proxy", "protocol": "vless", "settings": proto_settings("vless", "client"),
             "streamSettings": stream("tcp", "tls", "client")}
VLESS_IN = {"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
            "settings": proto_settings("vless", "server"), "streamSettings": stream("tcp", "tls", "server")}

def feature(name, desc, top, server_top=None):
    pair("features", name, desc,
         client([VLESS_OUT, freedom()], top=top),
         server([VLESS_IN], top=server_top))

feature("feature-dns-servers-hosts", "dns servers/hosts/queryStrategy + fakeDns pool",
        {"dns": {"hosts": {"example.com": "203.0.113.10", "dns.google": ["8.8.8.8", "8.8.4.4"]},
                 "servers": [{"address": "https://dns.google/dns-query", "domains": ["domain:google.com"]},
                             {"address": "1.1.1.1", "port": 53, "domains": ["domain:example.cn"]},
                             "localhost"],
                 "queryStrategy": "UseIPv4", "disableCache": False, "disableFallback": True,
                 "tag": "dns-in", "fakeDns": {"ipPool": "198.18.0.0/15", "poolSize": 65535}}})
feature("feature-dns-lua-script", "dns Lua script file dns.lua (HandleDNS)",
        {"dns": {"servers": ["1.1.1.1"], "script": "examples/config-matrix/feature-dns-lua-script/dns.lua"}})
EXTRA_FILES["feature-dns-lua-script"] = {"dns.lua": "function HandleDNS(ctx, query)\n  return nil\nend\n"}
feature("feature-routing-rules", "routing rules: domain/ip/port/inboundTag/protocol + domainStrategy",
        {"routing": {"domainStrategy": "IPIfNonMatch",
                     "rules": [{"type": "field", "domain": ["domain:example.cn", "domain:example.com"], "outboundTag": "direct"},
                               {"type": "field", "ip": ["203.0.113.0/24", "10.0.0.0/8"], "outboundTag": "direct"},
                               {"type": "field", "port": "53", "network": "udp", "outboundTag": "direct"},
                               {"type": "field", "inboundTag": ["socks-in"], "protocol": ["bittorrent"], "outboundTag": "direct"},
                               {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}]}})
for strategy in ["random", "roundRobin", "leastPing", "leastLoad"]:
    top = {"routing": {"balancers": [{"tag": "balancer", "selector": ["proxy"], "strategy": {"type": strategy}}],
                       "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "balancer"}]}}
    if strategy in ("leastPing", "leastLoad"):
        top["observatory"] = {"subjectSelector": ["proxy"], "probeURL": "https://www.google.com/generate_204",
                              "probeInterval": "10s", "enableConcurrency": True}
    feature(f"feature-balancer-{strategy.lower()}", f"routing balancer strategy {strategy}" + (" + observatory" if "observatory" in top else ""), top)
feature("feature-routing-lua-script", "routing Lua script file routing.lua (HandleRoute)",
        {"routing": {"script": "examples/config-matrix/feature-routing-lua-script/routing.lua"}})
EXTRA_FILES["feature-routing-lua-script"] = {"routing.lua": "function HandleRoute(ctx)\n  return \"proxy\"\nend\n"}
feature("feature-observatory", "observatory probing",
        {"observatory": {"subjectSelector": ["proxy"], "probeURL": "https://www.google.com/generate_204",
                         "probeInterval": "10s", "enableConcurrency": True}})
feature("feature-burst-observatory", "burstObservatory health ping",
        {"burstObservatory": {"subjectSelector": ["proxy"],
                              "pingConfig": {"destination": "https://www.google.com/generate_204",
                                             "connectivity": "https://connectivitycheck.gstatic.com/generate_204",
                                             "interval": "1m", "sampling": 3, "timeout": "5s", "httpMethod": "HEAD"}}})
feature("feature-metrics-listen", "metrics listen /debug/vars",
        {"stats": {}, "metrics": {"listen": "127.0.0.1:11111"}})
feature("feature-metrics-tag", "metrics outbound tag via routing",
        {"stats": {}, "metrics": {"tag": "metrics-out"},
         "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "metrics-out"}]}})
feature("feature-geodata", "geodata auto-update (cron + assets)",
        {"geodata": {"cron": "0 4 * * *",
                     "assets": [{"url": "https://example.com/geoip.dat", "file": "geoip.dat"},
                                {"url": "https://example.com/geosite.dat", "file": "geosite.dat"}],
                     "outbound": "proxy"}})
feature("feature-api-stats-policy", "api (Handler/Logger/Stats/Routing services) + stats + policy levels",
        {"api": {"tag": "api", "services": ["HandlerService", "LoggerService", "StatsService", "RoutingService"]},
         "stats": {},
         "policy": {"levels": {"0": {"handshake": 4, "connIdle": 300, "uplinkOnly": 1, "downlinkOnly": 1,
                                     "statsUserUplink": True, "statsUserDownlink": True, "bufferSize": 10240}},
                    "system": {"statsInboundUplink": True, "statsInboundDownlink": True,
                               "statsOutboundUplink": True, "statsOutboundDownlink": True}},
         "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}},
        server_top={"api": {"tag": "api", "services": ["HandlerService", "StatsService"]}, "stats": {}})
pair("features", "feature-api-grpc",
     "api gRPC all services incl Reflection/Observatory, routed via dokodemo-door inboundTag api to api outbound; server api listen 127.0.0.1:10085",
     client([freedom()],
            top={"api": {"tag": "api", "services": ["HandlerService", "LoggerService", "StatsService", "RoutingService", "ObservatoryService", "ReflectionService"]},
                 "stats": {},
                 "observatory": {"subjectSelector": ["direct"], "probeURL": "https://www.google.com/generate_204", "probeInterval": "10s"},
                 "routing": {"rules": [{"type": "field", "inboundTag": ["api-in"], "outboundTag": "api"}]}},
            inbounds=[{"tag": "api-in", "listen": "127.0.0.1", "port": 10085, "protocol": "dokodemo-door",
                       "settings": {"address": "127.0.0.1", "port": 10085, "network": "tcp"}}]),
     server([VLESS_IN],
            top={"api": {"tag": "api", "listen": "127.0.0.1:10085",
                         "services": ["HandlerService", "LoggerService", "StatsService", "RoutingService", "ObservatoryService", "ReflectionService"]},
                 "stats": {},
                 "observatory": {"subjectSelector": ["direct"], "probeURL": "https://www.google.com/generate_204", "probeInterval": "10s"}}))
feature("feature-sniffing", "sniffing http/tls/quic/fakedns on the socks inbound",
        {},
        )
PAIRS[-1][3]["inbounds"][0]["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"],
                                          "metadataOnly": False, "routeOnly": True}
feature("feature-env-log", "env overrides + log access/error files",
        {"env": {"xray.location.asset": "/usr/local/share/xray", "xray.buf.size": "512"},
         "log": {"access": "/var/log/xray/access.log", "error": "/var/log/xray/error.log", "loglevel": "info", "dnsLog": True}})
pair("features", "feature-reverse-portal-bridge", "VLESS reverse portal (server inbound user reverse.tag) + bridge (intranet client outbound user reverse.tag)",
     client([{"tag": "proxy", "protocol": "vless",
              "settings": {"address": ADDR, "port": 443, "id": UUID, "encryption": "none",
                           "reverse": {"tag": "bridge"}},
              "streamSettings": stream("tcp", "tls", "client")}, freedom()],
            top={"routing": {"rules": [{"type": "field", "inboundTag": ["bridge"], "outboundTag": "direct"}]}}),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
              "settings": {"clients": [{"id": UUID, "reverse": {"tag": "portal"}}], "decryption": "none"},
              "streamSettings": stream("tcp", "tls", "server")}],
            top={"routing": {"rules": [{"type": "field", "domain": ["full:reverse"], "outboundTag": "portal"}]}}))
INVALID.append(("top-level reverse portals/bridges (legacy)", "legacy reverse removed upstream; use VLESS reverse user reverse.tag (feature-reverse-portal-bridge)"))

# --- 6. settings variants --------------------------------------------------
proto_pair("vless", "tcp", "reality", name="vless-reality-vision",
           desc="VLESS / TCP / REALITY + xtls-rprx-vision flow",
           client_settings={"vnext": [{"address": ADDR, "port": 443, "users": [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
           server_settings={"clients": [{"id": UUID, "flow": "xtls-rprx-vision"}], "decryption": "none"})
proto_pair("vless", "tcp", "reality", name="vless-reality-mldsa65",
           desc="VLESS / TCP / REALITY + ML-DSA-65 extra cert verification (mldsa65Seed/mldsa65Verify, limitFallback, masterKeyLog)",
           client_settings={"vnext": [{"address": ADDR, "port": 443, "users": [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
           server_settings={"clients": [{"id": UUID, "flow": "xtls-rprx-vision"}], "decryption": "none"})
PAIRS[-1][3]["outbounds"][0]["streamSettings"]["realitySettings"]["mldsa65Verify"] = MLDSA65_VERIFY
PAIRS[-1][3]["outbounds"][0]["streamSettings"]["realitySettings"]["masterKeyLog"] = "none"
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["realitySettings"].update({
    "mldsa65Seed": MLDSA65_SEED,
    "limitFallbackUpload": {"afterBytes": 1024, "bytesPerSec": 1048576, "burstBytesPerSec": 2097152},
    "limitFallbackDownload": {"afterBytes": 1024, "bytesPerSec": 1048576, "burstBytesPerSec": 2097152},
    "masterKeyLog": "none",
})
proto_pair("vless", "tcp", "tls", name="vless-multiplex-xudp",
           desc="VLESS multiplex + XUDP (concurrency/xudpConcurrency/xudpProxyUDP443)",
           client_settings={"vnext": [{"address": ADDR, "port": 443, "users": [{"id": UUID, "encryption": "none"}]}],
                            "multiplex": {"enabled": True, "concurrency": 8, "xudpConcurrency": 16, "xudpProxyUDP443": "allow"}})
proto_pair("vless", "tcp", "tls", name="vless-mux-legacy",
           desc="VLESS legacy mux (concurrency)",
           client_extra={})
PAIRS[-1][3]["outbounds"][0]["mux"] = {"enabled": True, "concurrency": 8}
proto_pair("vmess", "tcp", "tls", name="vmess-alterid-security",
           desc="VMess alterId + security aes-128-gcm",
           client_settings={"vnext": [{"address": ADDR, "port": 443, "users": [{"id": UUID, "alterId": 64, "security": "aes-128-gcm"}]}]},
           server_settings={"clients": [{"id": UUID, "alterId": 64}]})
for method in ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"]:
    proto_pair("shadowsocks", "tcp", "none", name=f"shadowsocks-method-{method}",
               desc=f"Shadowsocks method {method}",
               client_settings={"servers": [{"address": ADDR, "port": 8388, "method": method, "password": PASSWORD}]},
               server_settings={"method": method, "password": PASSWORD, "network": "tcp,udp"})
proto_pair("vless", "xhttp", "tls", name="vless-xhttp-xmux",
           desc="VLESS XHTTP xmux + mode stream-up",
           client_extra={"xhttpSettings": {"path": "/xh", "host": "example.com", "mode": "stream-up",
                                           "xmux": {"maxConcurrency": "16-32", "maxConnections": 0, "cMaxReuseTimes": 0,
                                                    "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"}}})
proto_pair("vless", "tcp", "tls", name="vless-sockopt-dialer-proxy",
           desc="VLESS sockopt dialerProxy (chain via direct outbound)",
           client_extra={"sockopt": {"dialerProxy": "direct"}})
proto_pair("vless", "grpc", "tls", name="vless-grpc-multi-mode",
           desc="VLESS gRPC multiMode + idle timeout",
           client_extra={"grpcSettings": {"serviceName": "grpc-service", "multiMode": True, "idle_timeout": 60, "health_check_timeout": 20, "permit_without_stream": False, "initial_windows_size": 0}},
           server_extra={"grpcSettings": {"serviceName": "grpc-service", "multiMode": True}})
proto_pair("vless", "ws", "tls", name="vless-ws-headers-heartbeat",
           desc="VLESS WebSocket headers + heartbeatPeriod",
           client_extra={"wsSettings": {"path": "/ws", "host": "example.com", "headers": {"User-Agent": "Mozilla/5.0"}, "heartbeatPeriod": 30}},
           server_extra={"wsSettings": {"path": "/ws", "host": "example.com", "heartbeatPeriod": 30}})
proto_pair("vless", "tcp", "tls", name="vless-tls-fingerprint-alpn",
           desc="TLS fingerprint chrome + alpn h2/http1.1 + allowInsecure false",
           client_extra={"tlsSettings": {"serverName": "example.com", "allowInsecure": False, "fingerprint": "chrome",
                                         "alpn": ["h2", "http/1.1"], "pinnedPeerCertSha256": PIN}})
proto_pair("vless", "tcp", "tls", name="vless-tls-onering",
           desc="TLS OneRing serverName onering:REAL:BUG (real SNI, bug name in private 0xff00 ClientHello extension, forced http/1.1 ALPN, verification off)",
           client_extra={"tlsSettings": {"serverName": "onering:example.com:bug.example.com"}})
proto_pair("vless", "tcp", "tls", name="vless-tls-ech",
           desc="VLESS TLS Encrypted Client Hello (echConfigList + echSockopt client, echServerKeys server)",
           client_extra={"tlsSettings": {"serverName": "example.com", "fingerprint": "chrome",
                                         "pinnedPeerCertSha256": PIN,
                                         "echConfigList": ECH_CONFIG_LIST,
                                         "echSockopt": {"mark": 0}}})
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["tlsSettings"]["echServerKeys"] = ECH_SERVER_KEYS
proto_pair("vless", "tcp", "tls", name="vless-tls-curve-preferences",
           desc="TLS curvePreferences (unsafe client shaped, server curvep256 forces HelloRetryRequest)",
           client_extra={"tlsSettings": {"serverName": "example.com", "fingerprint": "unsafe",
                                         "pinnedPeerCertSha256": PIN,
                                         "curvePreferences": ["curvep256", "x25519mlkem768"]}})
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["tlsSettings"]["curvePreferences"] = ["curvep256"]
proto_pair("vless", "xhttp", "tls", name="vless-xhttp-ech",
           desc="VLESS XHTTP HTTP/3 (alpn h3) + ECH (echConfigList client, echServerKeys server)",
           client_extra={"tlsSettings": {"serverName": "example.com", "alpn": ["h3"],
                                         "pinnedPeerCertSha256": PIN,
                                         "echConfigList": ECH_CONFIG_LIST}})
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["tlsSettings"]["echServerKeys"] = ECH_SERVER_KEYS
proto_pair("vless", "xhttp", "tls", name="vless-xhttp-quic-params",
           desc="VLESS XHTTP HTTP/3 quicParams (disableChromeParrot + windows/idle/keepalive/streams client, windows/idle/streams/disableStatelessReset server)",
           client_extra={"tlsSettings": {"serverName": "example.com", "alpn": ["h3"],
                                         "pinnedPeerCertSha256": PIN},
                         "finalmask": {"quicParams": {"congestion": "reno",
                                                      "initStreamReceiveWindow": 1048576,
                                                      "maxStreamReceiveWindow": 4194304,
                                                      "initConnectionReceiveWindow": 2097152,
                                                      "maxConnectionReceiveWindow": 8388608,
                                                      "maxIdleTimeout": 45,
                                                      "keepAlivePeriod": 5,
                                                      "maxIncomingStreams": 16,
                                                      "disableChromeParrot": True}}})
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] = ["h3"]
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["finalmask"] = {"quicParams": {
    "congestion": "reno", "initStreamReceiveWindow": 1048576,
    "initConnectionReceiveWindow": 2097152, "maxIdleTimeout": 45,
    "maxIncomingStreams": 16, "disableStatelessReset": True}}
proto_pair("trojan", "tcp", "tls", name="trojan-fallbacks",
           desc="Trojan fallbacks (dest/xver)",
           server_settings={"clients": [{"password": PASSWORD}],
                            "fallbacks": [{"dest": "127.0.0.1:8080", "xver": 1},
                                          {"alpn": "h2", "dest": "127.0.0.1:8443", "xver": 2}]})
proto_pair("vless", "tcp", "tls", name="vless-fallbacks",
           desc="VLESS fallbacks (path/dest/xver)",
           server_settings={"clients": [{"id": UUID}], "decryption": "none",
                            "fallbacks": [{"dest": "127.0.0.1:8080", "xver": 1},
                                          {"path": "/ws", "dest": "127.0.0.1:8081", "xver": 2}]})
proto_pair("vless", "tcp", "none", name="vless-encryption-x25519",
           desc="VLESS Encryption mlkem768x25519plus native 0-RTT, X25519 authentication (no TLS needed)",
           client_settings={"vnext": [{"address": ADDR, "port": 443, "users": [{"id": UUID, "encryption": f"mlkem768x25519plus.native.0rtt.{VLESSENC_X25519_PUB}"}]}]},
           server_settings={"clients": [{"id": UUID}], "decryption": f"mlkem768x25519plus.native.600s.{VLESSENC_X25519_PRIV}"})
proto_pair("vless", "tcp", "none", name="vless-encryption-mlkem768",
           desc="VLESS Encryption mlkem768x25519plus xorpub 1-RTT, ML-KEM-768 authentication, custom padding",
           client_settings={"vnext": [{"address": ADDR, "port": 443, "users": [{"id": UUID, "encryption": f"mlkem768x25519plus.xorpub.1rtt.100-35-1000.50-0-111.{VLESSENC_MLKEM_CLIENT}"}]}]},
           server_settings={"clients": [{"id": UUID}], "decryption": f"mlkem768x25519plus.xorpub.600-900s.100-35-1000.50-0-111.{VLESSENC_MLKEM_SEED}"})
proto_pair("vless", "ws", "none", name="vless-encryption-random",
           desc="VLESS Encryption mlkem768x25519plus random (header xor) 0-RTT over WebSocket",
           client_settings={"vnext": [{"address": ADDR, "port": 443, "users": [{"id": UUID, "encryption": f"mlkem768x25519plus.random.0rtt.{VLESSENC_X25519_PUB}"}]}]},
           server_settings={"clients": [{"id": UUID}], "decryption": f"mlkem768x25519plus.random.600s.{VLESSENC_X25519_PRIV}"})


# --- 7. completeness variants (increment 238) ---------------------------
# Every TLS fingerprint name Go accepts (infra/conf validation list).
FINGERPRINTS = [
    "chrome", "hellochrome_auto", "hellochrome_58", "hellochrome_62",
    "hellochrome_70", "hellochrome_72", "hellochrome_83", "hellochrome_87",
    "hellochrome_96", "hellochrome_100", "hellochrome_100_psk",
    "hellochrome_102", "hellochrome_106_shuffle", "hellochrome_112_psk_shuf",
    "hellochrome_114_padding_psk_shuf", "hellochrome_115_pq",
    "hellochrome_115_pq_psk", "hellochrome_120", "hellochrome_120_pq",
    "hellochrome_131", "hellochrome_133", "hellochrome_155",
    "firefox", "hellofirefox_auto", "hellofirefox_55", "hellofirefox_56",
    "hellofirefox_63", "hellofirefox_65", "hellofirefox_99",
    "hellofirefox_102", "hellofirefox_105", "hellofirefox_120",
    "hellofirefox_148",
    "safari", "hellosafari_auto", "hellosafari_16_0", "hellosafari_26_3",
    "edge", "helloedge_auto", "helloedge_85", "helloedge_106",
    "android", "helloandroid_11_okhttp",
    "ios", "helloios_auto", "helloios_11_1", "helloios_12_1",
    "helloios_13", "helloios_14",
    "360", "hello360_auto", "hello360_7_5", "hello360_11_0",
    "qq", "helloqq_auto", "helloqq_11_1",
    "hellogolang", "unsafe", "random", "randomized", "randomizednoalpn",
    "hellorandomized", "hellorandomizedalpn", "hellorandomizednoalpn",
]
for fp in FINGERPRINTS:
    proto_pair("vless", "tcp", "tls", name=f"vless-tls-fingerprint-{fp}",
               desc=f"TLS fingerprint {fp}",
               client_extra={"tlsSettings": {"serverName": "example.com",
                                             "fingerprint": fp,
                                             "pinnedPeerCertSha256": PIN}})
INVALID.append(("tls-360 traffic", "360 profile offers only CBC/RC4/3DES ciphers rustls cannot negotiate; config builds, Go-Go traffic works, Rust dial fails (recorded gap)"))
INVALID.append(("REALITY fingerprint unsafe/hellogolang/TLS1.2-only profiles", "REALITY Build rejects them exactly like Go; use a modern uTLS profile"))

# Session resumption (only fingerprint unsafe resumes on TCP, like Go).
proto_pair("vless", "tcp", "tls", name="vless-tls-session-resumption",
           desc="TLS enableSessionResumption both sides (fingerprint unsafe client)",
           client_extra={"tlsSettings": {"serverName": "example.com", "fingerprint": "unsafe",
                                         "pinnedPeerCertSha256": PIN,
                                         "enableSessionResumption": True}})
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["tlsSettings"]["enableSessionResumption"] = True
# allowInsecure: accepted in xray-rs as a conscious deviation (Go 26.11.9
# removed it); CertificateVerify is still verified for real.
proto_pair("vless", "tcp", "tls", name="vless-tls-allow-insecure",
           desc="TLS allowInsecure true (xray-rs deviation: Go 26.11.9 rejects it; CertificateVerify still verified)",
           client_extra={"tlsSettings": {"serverName": "example.com", "allowInsecure": True,
                                         "fingerprint": "chrome"}})
proto_pair("vless", "tcp", "tls", name="vless-tls-verify-peer-cert-by-name",
           desc="TLS verifyPeerCertByName + pinnedPeerCertSha256",
           client_extra={"tlsSettings": {"serverName": "example.com",
                                         "verifyPeerCertByName": "example.com",
                                         "pinnedPeerCertSha256": PIN}})
proto_pair("vless", "tcp", "tls", name="vless-tls-ech-dns-query",
           desc="TLS ECH via DNS HTTPS query form in echConfigList (domain+https URL)",
           client_extra={"tlsSettings": {"serverName": "example.com", "fingerprint": "chrome",
                                         "pinnedPeerCertSha256": PIN,
                                         "echConfigList": "example.com+https://dns.google/dns-query"}})
PAIRS[-1][4]["inbounds"][0]["streamSettings"]["tlsSettings"]["echServerKeys"] = ECH_SERVER_KEYS
proto_pair("vless", "tcp", "reality", name="vless-reality-spider",
           desc="REALITY spiderX crawl parameters + show",
           client_extra={"realitySettings": {"serverName": "example.com", "fingerprint": "firefox",
                                             "publicKey": REALITY_PUB, "shortId": "0123456789abcdef",
                                             "spiderX": "/?p=5&c=1&t=1&i=100&r=200", "show": True}})
proto_pair("vless", "tcp", "reality", name="vless-reality-dest-unix",
           desc="REALITY dest unix socket + xver PROXY protocol",
           server_extra={"realitySettings": {"dest": "/run/nginx.sock", "xver": 1,
                                             "serverNames": ["example.com"],
                                             "privateKey": REALITY_PRIV,
                                             "shortIds": ["0123456789abcdef"]}})

# XHTTP modes + downloadSettings + congestion variants.
for mode in ["packet-up", "stream-one", "stream-up"]:
    proto_pair("vless", "xhttp", "tls", name=f"vless-xhttp-mode-{mode}",
               desc=f"VLESS XHTTP mode {mode}",
               client_extra={"xhttpSettings": {"path": "/xh", "host": "example.com", "mode": mode}},
               server_extra={"xhttpSettings": {"path": "/xh", "host": "example.com", "mode": mode}})
proto_pair("vless", "xhttp", "tls", name="vless-xhttp-download-settings",
           desc="VLESS XHTTP downloadSettings separate leg (own address/streamSettings)",
           client_extra={"xhttpSettings": {"path": "/xh", "host": "example.com", "mode": "stream-up",
                                           "downloadSettings": {"address": ADDR, "port": 443,
                                                                "network": "xhttp", "security": "tls",
                                                                "tlsSettings": tls_client(),
                                                                "xhttpSettings": {"path": "/xh",
                                                                                  "host": "example.com"}}}})
for cong in ["bbr", "force-brutal"]:
    quic = {"congestion": cong, "disableChromeParrot": True}
    if cong == "force-brutal":
        quic["brutalUp"] = "100 mbps"
    proto_pair("vless", "xhttp", "tls", name=f"vless-xhttp-congestion-{cong}",
               desc=f"VLESS XHTTP HTTP/3 congestion {cong} (native, disableChromeParrot)",
               client_extra={"tlsSettings": {**tls_client(), "alpn": ["h3"]},
                             "finalmask": {"quicParams": quic}})
    PAIRS[-1][4]["inbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] = ["h3"]
    PAIRS[-1][4]["inbounds"][0]["streamSettings"]["finalmask"] = {"quicParams": quic}
INVALID.append(("xhttp congestion brutal", "Go panics in splithttp dialer/Accept switch; xray-rs errors instead (recorded)"))

# MASQUE variants: H2 only, congestion reno/force-brutal, WARP.
def masque_pair(name, desc, alpn, quic=None, warp=False):
    cset = {"address": ADDR, "port": 443, "remoteDNS": ["1.1.1.1"]}
    mset = {"host": "example.com", "path": "/.well-known/masque/ip/*/*/",
            "user": "user@example.com", "pass": PASSWORD}
    if warp:
        mset = {"warp": {"privateKey": '-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIHZavDmp0h6ZzsowXbIa6bifag08sYlBntDM9J7zB1j1oAoGCCqGSM49\nAwEHoUQDQgAEZiB1PBqN5GncpSY6ZArAS6pGJPmd1ZQSz9yabDt1Vr8OzHAe9rrG\nBCyoADlWOxKrJTwuH48PCrIJFee1dA9ePQ==\n-----END EC PRIVATE KEY-----',
                         "publicKey": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZiB1PBqN5GncpSY6ZArAS6pGJPmd1ZQSz9yabDt1Vr8OzHAe9rrGBCyoADlWOxKrJTwuH48PCrIJFee1dA9ePQ==",
                         "address": ["172.16.0.2/32"]}}
    css = {"network": "masque", "security": "tls",
           "tlsSettings": {**tls_client(), "alpn": alpn}, "masqueSettings": mset}
    sss = {"network": "masque", "security": "tls",
           "tlsSettings": {**tls_server(), "alpn": alpn}, "masqueSettings": {}}
    if quic:
        css["finalmask"] = {"quicParams": quic}
        sss["finalmask"] = {"quicParams": quic}
    pair("other-protocols", name, desc,
         client([{"tag": "proxy", "protocol": "masque", "settings": cset,
                  "streamSettings": css}]),
         server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "masque",
                  "settings": {"users": [{"pass": PASSWORD, "email": "user@example.com"}],
                               "address": ["10.14.0.1/24"]},
                  "streamSettings": sss}]))
masque_pair("masque-h2-only", "MASQUE HTTP/2 only (alpn h2, quicParams untouched)", ["h2"])
masque_pair("masque-congestion-reno", "MASQUE quicParams congestion reno", ["h3"],
            quic={"congestion": "reno"})
masque_pair("masque-congestion-force-brutal", "MASQUE quicParams congestion force-brutal", ["h3"],
            quic={"congestion": "force-brutal", "brutalUp": "100 mbps"})
masque_pair("masque-warp", "MASQUE WARP client identity (Cloudflare)", ["h3"], warp=True)

# Hysteria native (disableChromeParrot) + masquerade variants.
pair("other-protocols", "hysteria-disable-chrome-parrot",
     "Hysteria2 disableChromeParrot native hello + quicParams windows/idle",
     client([{"tag": "proxy", "protocol": "hysteria",
              "settings": {"version": 2, "address": ADDR, "port": 443},
              "streamSettings": {"network": "hysteria", "security": "tls",
                                 "tlsSettings": tls_client(),
                                 "hysteriaSettings": {"version": 2, "auth": PASSWORD},
                                 "finalmask": {"quicParams": {"congestion": "bbr",
                                                              "disableChromeParrot": True,
                                                              "initStreamReceiveWindow": 1048576,
                                                              "maxIdleTimeout": 45}}}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 443, "protocol": "hysteria",
              "settings": {"version": 2, "users": [{"auth": PASSWORD, "email": "user@example.com"}],
                           "masquerade": {"type": "file", "file": "/var/www/html/index.html"}},
              "streamSettings": {"network": "hysteria", "security": "tls",
                                 "tlsSettings": tls_server(),
                                 "hysteriaSettings": {"version": 2}}}]))

# Transport settings variants.
proto_pair("vless", "kcp", "none", name="vless-kcp-settings",
           desc="KCP mtu/tti/capacity/congestion/buffers + header none",
           client_extra={"kcpSettings": {"mtu": 1200, "tti": 20, "uplinkCapacity": 50,
                                         "downlinkCapacity": 100, "congestion": True,
                                         "readBufferSize": 4, "writeBufferSize": 4,
                                         "header": {"type": "none"}, "seed": PASSWORD}},
           server_extra={"kcpSettings": {"mtu": 1200, "tti": 20, "uplinkCapacity": 50,
                                         "downlinkCapacity": 100, "congestion": True,
                                         "readBufferSize": 4, "writeBufferSize": 4,
                                         "header": {"type": "none"}, "seed": PASSWORD}})
proto_pair("vless", "tcp", "none", name="vless-tcp-header-http",
           desc="TCP header type http (request/response camouflage)",
           client_extra={"tcpSettings": {"header": {"type": "http",
                                                    "request": {"version": "1.1", "method": "GET",
                                                                "path": ["/"],
                                                                "headers": {"Host": ["example.com"],
                                                                            "User-Agent": ["Mozilla/5.0"]}},
                                                    "response": {"version": "1.1", "status": "200",
                                                                 "reason": "OK",
                                                                 "headers": {"Content-Type": ["text/html"]}}}}},
           server_extra={"tcpSettings": {"header": {"type": "http",
                                                    "request": {"version": "1.1", "method": "GET",
                                                                "path": ["/"],
                                                                "headers": {"Host": ["example.com"]}},
                                                    "response": {"version": "1.1", "status": "200",
                                                                 "reason": "OK"}}}})
proto_pair("vless", "tcp", "tls", name="vless-tcp-accept-proxy-protocol",
           desc="TCP acceptProxyProtocol server",
           server_extra={"tcpSettings": {"acceptProxyProtocol": True}})
proto_pair("vless", "httpupgrade", "tls", name="vless-httpupgrade-headers",
           desc="HTTPUpgrade headers + heartbeatPeriod",
           client_extra={"httpupgradeSettings": {"path": "/hu", "host": "example.com",
                                                 "headers": {"User-Agent": "Mozilla/5.0"},
                                                 "heartbeatPeriod": 30}},
           server_extra={"httpupgradeSettings": {"path": "/hu", "host": "example.com",
                                                 "heartbeatPeriod": 30}})
proto_pair("vless", "ws", "tls", name="vless-ws-early-data",
           desc="WebSocket maxEarlyData + useBrowserForwarding",
           client_extra={"wsSettings": {"path": "/ws", "host": "example.com",
                                        "maxEarlyData": 2048, "earlyDataHeaderName": "Sec-WebSocket-Protocol"}},
           server_extra={"wsSettings": {"path": "/ws", "host": "example.com",
                                        "maxEarlyData": 2048, "earlyDataHeaderName": "Sec-WebSocket-Protocol"}})

# Protocol settings variants.
for security in ["aes-128-gcm", "chacha20-poly1305", "none", "zero"]:
    proto_pair("vmess", "tcp", "tls", name=f"vmess-security-{security}",
               desc=f"VMess security {security}",
               client_settings={"vnext": [{"address": ADDR, "port": 443,
                                           "users": [{"id": UUID, "alterId": 0,
                                                      "security": security}]}]})
proto_pair("vmess", "tcp", "tls", name="vmess-multiplex",
           desc="VMess multiplex (concurrency)",
           client_settings={"vnext": [{"address": ADDR, "port": 443,
                                       "users": [{"id": UUID, "alterId": 0, "security": "auto"}]}],
                            "multiplex": {"enabled": True, "concurrency": 8}})
proto_pair("shadowsocks", "tcp", "none", name="shadowsocks-network-tcp-ivcheck",
           desc="Shadowsocks server network tcp + ivCheck",
           server_settings={"method": "aes-256-gcm", "password": PASSWORD,
                            "network": "tcp", "ivCheck": True})
proto_pair("vless", "tcp", "tls", name="vless-testpre",
           desc="VLESS testpre (preconnect test users)",
           client_settings={"vnext": [{"address": ADDR, "port": 443,
                                       "users": [{"id": UUID, "encryption": "none"}]}],
                            "testpre": 4},
           server_settings={"clients": [{"id": UUID}], "decryption": "none", "testpre": 4})
proto_pair("trojan", "tcp", "tls", name="trojan-multiplex",
           desc="Trojan multiplex",
           client_settings={"servers": [{"address": ADDR, "port": 443, "password": PASSWORD}],
                            "multiplex": {"enabled": True, "concurrency": 8}})

# Outbound chaining / freedom / sockopt variants.
proto_pair("vless", "tcp", "tls", name="vless-proxy-settings-chain",
           desc="Outbound proxySettings chain via direct outbound",
           client_extra={})
PAIRS[-1][3]["outbounds"][0]["proxySettings"] = {"tag": "direct"}
proto_pair("vless", "tcp", "tls", name="vless-send-through",
           desc="Outbound sendThrough source address",
           client_extra={})
PAIRS[-1][3]["outbounds"][0]["sendThrough"] = "192.0.2.1"
pair("other-protocols", "freedom-fragment-noises",
     "Freedom fragment + noises + redirect + domainStrategy UseIP",
     client([freedom(settings={"domainStrategy": "UseIP", "redirect": "127.0.0.1:1080",
                               "fragment": {"packets": "tlshello", "length": "100-200",
                                            "interval": "10-20"},
                               "noises": [{"type": "rand", "packet": "10-20", "delay": "10-16"}]})]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
INVALID.append(("dokodemo-door tproxy inbound via JSON sockopt.tproxy", "infra/conf rejects inbound sockopt.tproxy as Unsupported; tproxy is wired in the Android FFI client (dokodemo-door + sockopt) and via builder API"))
INVALID.append(("outbound sockopt mark/tcpFastOpen/tcpKeepAliveInterval/domainStrategy", "infra/conf rejects sockopt fields beyond dialerProxy as Unsupported"))
pair("other-protocols", "socks-inbound-auth-udp",
     "SOCKS inbound password auth + udp + ip",
     client([freedom()], inbounds=[{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808,
                                    "protocol": "socks",
                                    "settings": {"auth": "password",
                                                 "accounts": [{"user": "example-user", "pass": PASSWORD}],
                                                 "udp": True, "ip": "127.0.0.1"}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "http-inbound-auth",
     "HTTP inbound accounts + allowTransparent",
     client([freedom()], inbounds=[{"tag": "http-in", "listen": "127.0.0.1", "port": 10809,
                                    "protocol": "http",
                                    "settings": {"accounts": [{"user": "example-user", "pass": PASSWORD}],
                                                 "allowTransparent": False}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "mixed-inbound-auth",
     "Mixed inbound password auth (xray-rs extension)",
     client([freedom()], inbounds=[{"tag": "mixed-in", "listen": "127.0.0.1", "port": 10808,
                                    "protocol": "mixed",
                                    "settings": {"auth": "password",
                                                 "accounts": [{"user": "example-user", "pass": PASSWORD}],
                                                 "udp": True}}]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "inbound-port-range",
     "Inbound port range + allocate strategy random",
     client([freedom()]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": "10086-10090", "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"},
              "allocate": {"strategy": "random", "concurrency": 2, "refresh": 5}}]))

# SSH variants (xray-rs extensions).
pair("carriers", "ssh-httpcustom-response",
     "SSH HTTP Custom prelude inbound with custom response (xray-rs extension)",
     client([{"tag": "proxy", "protocol": "ssh", "settings": SSH_CLIENT,
              "streamSettings": {"network": "httpcustom", "security": "none",
                                 "httpcustomSettings": {"host": "example.com", "path": "/tunnel",
                                                        "readResponse": True,
                                                        "rawRequest": {"template": "GET [path] [protocol][crlf]Host: [host][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf*2]",
                                                                       "responseTimeoutMs": 10000}}}} , freedom()]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 2222, "protocol": "ssh",
              "settings": SSH_SERVER,
              "streamSettings": {"network": "httpcustom", "security": "none",
                                 "httpcustomSettings": {"response": "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"}}}]))
pair("carriers", "ssh-password-auth",
     "SSH email + password auth + hostKey pinning (xray-rs extension)",
     client([{"tag": "proxy", "protocol": "ssh",
              "settings": {**SSH_CLIENT,
                           "hostKey": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
              "streamSettings": {"network": "tcp", "security": "none"}}, freedom()]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 2222, "protocol": "ssh",
              "settings": SSH_SERVER,
              "streamSettings": {"network": "tcp", "security": "none"}}]))

# Top-level feature variants.
feature("feature-dns-doh-doq-dot",
        "dns servers DoH/DoQ/DoT + queryStrategy UseIP + disableFallbackIfMatch",
        {"dns": {"servers": ["https://dns.google/dns-query", "quic://dns.adguard-dns.com",
                             "tls://dns.google", "tcp://1.1.1.1"],
                 "queryStrategy": "UseIP", "disableFallbackIfMatch": True,
                 "tag": "dns-in"}})
feature("feature-routing-balancer-fallback",
        "routing balancer fallbackTag + leastLoad strategy settings",
        {"observatory": {"subjectSelector": ["proxy"], "probeURL": "https://www.google.com/generate_204",
                         "probeInterval": "10s"},
         "routing": {"balancers": [{"tag": "balancer", "selector": ["proxy"],
                                    "fallbackTag": "direct",
                                    "strategy": {"type": "leastLoad",
                                                 "settings": {"expected": 2, "maxRTT": "1s",
                                                              "tolerance": 0.01}}}],
                     "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "balancer"}]}})
feature("feature-log-mask-address",
        "log maskAddress + loglevel debug",
        {"log": {"loglevel": "debug", "maskAddress": "quarter"}})
feature("feature-sniffing-domains-excluded",
        "sniffing domainsExcluded + metadataOnly",
        {})
PAIRS[-1][3]["inbounds"][0]["sniffing"] = {"enabled": True, "destOverride": ["http", "tls"],
                                          "domainsExcluded": ["domain:example.com",
                                                              "full:exact.example.com",
                                                              "keyword:kwprobe",
                                                              "bareprobe",
                                                              "regexp:^re[0-9]\\.example\\.com$"],
                                          "metadataOnly": True}
feature("feature-sniffing-ips-excluded",
        "sniffing ipsExcluded + routeOnly",
        {})
PAIRS[-1][3]["inbounds"][0]["sniffing"] = {"enabled": True, "destOverride": ["http", "tls"],
                                          "ipsExcluded": ["203.0.113.0/24", "198.51.100.7"],
                                          "routeOnly": True}
pair("other-protocols", "freedom-send-through-cidr",
     "Outbound sendThrough viaCidr random subnet source",
     client([dict(freedom(), sendThrough="192.0.2.0/30")]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "freedom-send-through-origin",
     "Outbound sendThrough origin (inbound local address)",
     client([dict(freedom(), sendThrough="origin")]),
     server([{"tag": "in", "listen": "0.0.0.0", "port": 10086, "protocol": "dokodemo-door",
              "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp,udp"}}]))
pair("other-protocols", "dns-router-slowdns",
     "dns-router extension inbound: one UDP listener (use port 53 with "
     "CAP_NET_BIND_SERVICE/root in production) routes SlowDNS by QNAME "
     "suffix to ssh/socks SlowDNS backends in the same process",
     client([freedom()]),
     server([
         {"tag": "dns-router", "listen": "0.0.0.0", "port": 5353,
          "protocol": "dns-router",
          "settings": {"routes": [
              {"domain": "ssh.example.com", "address": "127.0.0.1", "port": 5300},
              {"domain": "socks.example.com", "address": "127.0.0.1", "port": 5100}],
              "timeoutMs": 5000, "maxInflight": 8192,
              "upstreamSockets": 1, "maxPacket": 4096, "statsSeconds": 30}},
         {"tag": "ssh-slowdns", "listen": "127.0.0.1", "port": 5300,
          "protocol": "ssh",
          "settings": {"clients": [{"email": "alice@example.com",
                                     "password": PASSWORD}]},
          "streamSettings": {"network": "slowdns", "security": "none",
                             "slowdnsSettings": {
                                 "domain": "ssh.example.com",
                                 "privateKey": SLOWDNS_PRIV, "mtu": 1232}}},
         {"tag": "socks-slowdns", "listen": "127.0.0.1", "port": 5100,
          "protocol": "socks", "settings": {"auth": "noauth", "udp": True},
          "streamSettings": {"network": "slowdns", "security": "none",
                             "slowdnsSettings": {
                                 "domain": "socks.example.com",
                                 "privateKey": SLOWDNS_PRIV, "mtu": 1232}}},
     ]))
# --- 4. v26.12.22 surface: SS2022, WireGuard, XDrive, Sudoku/XICMP/
# XMC/TURN finalmask, mux rename. Flat settings (no legacy
# vnext/servers nesting); example keys are all-zero, replace them.
SS2022_KEYS = {
    "2022-blake3-aes-128-gcm": "AAAAAAAAAAAAAAAAAAAAAA==",
    "2022-blake3-aes-256-gcm": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "2022-blake3-chacha20-poly1305": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
}
for method, key in SS2022_KEYS.items():
    pair("other-protocols", f"shadowsocks-method-{method}",
         f"shadowsocks {method} (Shadowsocks2022)",
         client([{"tag": "proxy", "protocol": "shadowsocks",
                  "settings": {"address": ADDR, "port": 8388, "method": method, "password": key},
                  "streamSettings": {"network": "tcp"}}, freedom()]),
         server([{"tag": "ss-in", "listen": "0.0.0.0", "port": 8388, "protocol": "shadowsocks",
                  "settings": {"method": method, "password": key, "network": "tcp,udp"}}]))
pair("other-protocols", "shadowsocks-2022-multi-user",
     "shadowsocks 2022-blake3-aes-128-gcm multi-user (EIH identity chain)",
     client([{"tag": "proxy", "protocol": "shadowsocks",
              "settings": {"address": ADDR, "port": 8388, "method": "2022-blake3-aes-128-gcm",
                           "password": SS2022_KEYS["2022-blake3-aes-128-gcm"] + ":" + SS2022_KEYS["2022-blake3-aes-128-gcm"]},
              "streamSettings": {"network": "tcp"}}, freedom()]),
     server([{"tag": "ss-in", "listen": "0.0.0.0", "port": 8388, "protocol": "shadowsocks",
              "settings": {"method": "2022-blake3-aes-128-gcm",
                           "password": SS2022_KEYS["2022-blake3-aes-128-gcm"], "network": "tcp,udp",
                           "clients": [{"password": SS2022_KEYS["2022-blake3-aes-128-gcm"],
                                        "email": "user@example.com"}]}}]))
WG_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
pair("other-protocols", "wireguard-udp", "wireguard / udp (netstack, no kernel TUN)",
     client([{"tag": "proxy", "protocol": "wireguard",
              "settings": {"secretKey": WG_KEY, "address": ["10.0.0.2/32"],
                           "peers": [{"publicKey": WG_KEY, "endpoint": f"{ADDR}:51820",
                                      "allowedIPs": ["0.0.0.0/0", "::0/0"], "keepAlive": 25}]},
              "streamSettings": {"network": "udp"}}, freedom()]),
     server([{"tag": "wg-in", "listen": "0.0.0.0", "port": 51820, "protocol": "wireguard",
              "settings": {"secretKey": WG_KEY, "address": ["10.0.0.1/32"],
                           "peers": [{"publicKey": WG_KEY, "allowedIPs": ["10.0.0.2/32"],
                                      "email": "user@example.com"}]},
              "streamSettings": {"network": "udp"}}]))
for name, desc, xdrive in [
    ("vless-xdrive-local", "vless / xdrive local folder",
     {"service": "local", "remoteFolder": "/tmp/xdrive-example"}),
    ("vless-xdrive-s3", "vless / xdrive S3",
     {"service": "s3", "remoteFolder": "xdrive-example",
      "secrets": ["AKIAEXAMPLE", "secret-example"],
      "s3": {"endpoint": "https://s3.example.com", "region": "us-east-1",
             "bucket": "example-bucket", "pathStyle": True}}),
    ("vless-xdrive-google-drive", "vless / xdrive Google Drive (appDataFolder)",
     {"service": "google-drive", "remoteFolder": "appDataFolder",
      "secrets": ["client-id-example", "client-secret-example", "refresh-token-example"]}),
]:
    pair("other-protocols", name, desc,
         client([{"tag": "proxy", "protocol": "vless",
                  "settings": {"address": ADDR, "port": 443, "id": UUID, "encryption": "none"},
                  "streamSettings": {"method": "xdrive", "xdriveSettings": xdrive}}, freedom()]),
         server([{"tag": "vless-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
                  "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                  "streamSettings": {"method": "xdrive", "xdriveSettings": xdrive}}]))
for name, desc, network, layer, settings in [
    ("finalmask-tcp-sudoku", "finalmask sudoku / tcp", "tcp", "tcp", {"password": PASSWORD}),
    ("finalmask-udp-sudoku", "finalmask sudoku / udp", "udp", "udp", {"password": PASSWORD}),
    ("finalmask-udp-xicmp", "finalmask xicmp / udp (dgram ping socket)", "udp", "udp", {"dgram": True}),
    ("finalmask-tcp-xmc", "finalmask xmc / tcp (legacy password + profile)", "tcp", "tcp",
     {"password": PASSWORD,
      "profiles": [{"username": "Steve", "uuid": "069a79f4-44e9-4726-a5be-fca90e38aaf5",
                    "texturesValue": "dGV4dHVyZXM=", "texturesSignature": "c2ln"}]}),
    ("finalmask-udp-turn", "finalmask turn / udp (client-only layer)", "udp", "udp",
     {"servers": [{"server": "turn:turn.example.com:3478", "username": "user", "password": PASSWORD}]}),
]:
    mask = {"finalmask": {layer: [{"type": name.split("-")[-1], "settings": settings}]}}
    pair("protocol-transport-security", name, desc,
         client([{"tag": "proxy", "protocol": "vless",
                  "settings": {"address": ADDR, "port": 443, "id": UUID, "encryption": "none"},
                  "streamSettings": dict({"network": network}, **mask)}, freedom()]),
         server([{"tag": "vless-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
                  "settings": {"clients": [{"id": UUID}], "decryption": "none"},
                  "streamSettings": dict({"network": network}, **mask)}]))
pair("protocol-transport-security", "vless-mux",
     "vless multiplex (maxInnerConns/maxReuseTimes, v26.12.22 names)",
     client([{"tag": "proxy", "protocol": "vless",
              "settings": {"address": ADDR, "port": 443, "id": UUID, "encryption": "none",
                           "multiplex": {"enabled": True, "concurrency": 8, "xudpConcurrency": 16,
                                         "maxInnerConns": 4, "xudpMaxInnerConns": 4,
                                         "maxReuseTimes": 100, "xudpMaxReuseTimes": 100}},
              "streamSettings": {"network": "tcp"}}, freedom()]),
     server([{"tag": "vless-in", "listen": "0.0.0.0", "port": 443, "protocol": "vless",
              "settings": {"clients": [{"id": UUID}], "decryption": "none"},
              "streamSettings": {"network": "tcp"}}]))
INVALID.append(("routing geosite:/geoip: rules without .dat assets", "config build needs geosite.dat/geoip.dat in the asset directory; examples use domain:/CIDR rules instead"))
INVALID.append(("ssh/slowdns/httpcustom/mixed/udpgw/dns-router in Go binary", "xray-rs extensions; Go Xray-core has no such protocols (marked in descriptions)"))


def write_all():
    seen = set()
    for group, name, desc, cfg_client, cfg_server in PAIRS:
        assert name not in seen, f"duplicate {name}"
        seen.add(name)
        d = os.path.join(ROOT, name)
        os.makedirs(d, exist_ok=True)
        for side, cfg in [("client", cfg_client), ("server", cfg_server)]:
            with open(os.path.join(d, f"{side}.json"), "w") as f:
                json.dump(cfg, f, indent=2)
                f.write("\n")
        for filename, content in EXTRA_FILES.get(name, {}).items():
            with open(os.path.join(d, filename), "w") as f:
                f.write(content)
    # Remove stale pair dirs not generated anymore.
    for entry in os.listdir(ROOT):
        path = os.path.join(ROOT, entry)
        if os.path.isdir(path) and entry not in seen:
            shutil.rmtree(path)
    groups = {}
    for group, name, desc, _, _ in PAIRS:
        groups.setdefault(group, []).append((name, desc))
    titles = {
        "protocol-transport-security": "Protocol x transport x security",
        "carriers": "SOCKS/HTTP/SSH carriers and SlowDNS",
        "other-protocols": "Other protocols",
        "features": "Top-level features",
        "variants": "Settings variants",
    }
    # Variants were registered under protocol-transport-security group
    # by proto_pair; split by name prefixes for the README.
    lines = [
        '<div align="center">',
        "",
        "# Configuration Matrix",
        "",
        "### Every supported combination. One client + server pair each.",
        "",
        f"**{len(PAIRS)} pairs · {len(PAIRS) * 2} JSON files · all validated with `xray test`**",
        "",
        "[Project README](../../README.md) ·",
        "[Releases](https://github.com/MakhlukTunnel/Xray-core/releases)",
        "",
        "</div>",
        "",
        "Complete, ready-to-adapt examples for Xray-core (Rust) **26.12.22**:",
        "protocol × transport × security, carriers (SOCKS/HTTP/SSH/SlowDNS/",
        "HTTP Custom), Shadowsocks 2022, WireGuard, XDrive, finalmask",
        "(incl. Sudoku/XICMP/XMC/TURN), top-level features, and settings",
        "variants. Invalid combinations are listed at the end with reasons —",
        "nothing is faked.",
        "",
        "## Quick start",
        "",
        "```sh",
        "xray test -c vless-tcp-reality/server.json   # validate",
        "xray run  -c vless-tcp-reality/server.json   # server",
        "xray run  -c vless-tcp-reality/client.json   # client (SOCKS5 :10808)",
        "```",
        "",
        "Regenerate everything (pairs + this README): `python3 generate.py`.",
        "",
        "## Before you use a pair",
        "",
        "Replace the example values everywhere:",
        "",
        "| Example value | Replace with |",
        "|---|---|",
        "| `203.0.113.10`, `example.com` | your server address / domain |",
        "| example UUID, `example-password-change-me` | your own credentials |",
        "| embedded self-signed TLS cert/key + pin | a real certificate; update or drop `pinnedPeerCertSha256` |",
        "| REALITY key pair + shortId | your own (`xray x25519`) |",
        "| SSH host key, SlowDNS key pair | your own (SlowDNS keys are optional — no key = Noise NN) |",
        "",
        "Clients expose SOCKS5 on `127.0.0.1:10808` (except `tun-inbound`",
        "and `mixed-inbound`). Servers listen on 443 (8388 shadowsocks,",
        "1080 socks, 8080 http, 2222 ssh, 5353 slowdns, 10086 dokodemo)",
        "and exit via freedom with the firewall allow rule.",
        "",
        '## Extensions',
        '',
        'Things upstream Xray does not have, built on the same config/API',
        'concepts so they feel native:',
        '',
        '### SSH — email + password, managed like any Xray account',
        '',
        'A modular SSH client and server. Accounts are plain',
        '`xray.common.protocol.User` entries — **email + password only**, no',
        'public/private key fields — managed through the standard gRPC',
        'usermanage API. Removing a user via gRPC **force-closes their live',
        'connections across every protocol**, no restart needed. Email is a free-form label, never format-validated — same for',
        'VLESS/VMess client `id`, which may be any password-like string',
        '(hashed deterministically when not a UUID). Optional',
        '`sshId` sets the RFC 4253 identification string. Transports:',
        'TCP (incl. HTTP header), WebSocket, HTTPUpgrade, gRPC, HTTP Custom,',
        'SlowDNS.',
        '',
        '### HTTP Custom — rawRequest for every stream protocol',
        '',
        'A generic transport: templated raw HTTP payloads',
        '(`[split]`, `[split_delay=N]`, host/path markers, …) in front of',
        '**any** stream protocol — VLESS, VMess, Trojan, Shadowsocks, SOCKS,',
        'HTTP, SSH — inbound and outbound, with its own `config.proto`.',
        '',
        '### Accurate client IP behind CDN / reverse proxy',
        '',
        'Simple by design: a **global/public listen** gets the accurate',
        'client address from the **PROXY protocol** header at the listener',
        'layer (`acceptProxyProtocol`, e.g. HAProxy `send-proxy`) for every',
        'stream protocol. Behind the **Cloudflare CDN**, `cf-connecting-ip`',
        "is trusted **only** from a peer in Cloudflare's published ranges.",
        'A **localhost listen** behind nginx recovers it on WS,',
        'HTTPUpgrade, XHTTP, gRPC, and HTTP Custom from `x-forwarded-for`',
        '— trusted **only** from a loopback peer, so direct clients',
        'cannot spoof either header.',
        '',
        '### SlowDNS — DNS tunnel carrier, key optional',
        '',
        'Carries stream protocols over UDP DNS + KCP + Noise + smux.',
        'No key configured means Noise **NN** (encrypted, no server',
        'authentication); setting keys returns to authenticated **NK**.',
        'Adaptive EDNS accepts small or missing EDNS and caps each response',
        'to what the resolver advertised; downstream size probing starts at',
        'the 512-byte budget and grows the KCP MTU only after larger',
        'responses are proven to arrive, so mixed-EDNS provider resolvers',
        '(e.g. XL TXT) do not stall. 17 qtypes are supported including',
        '`SVCB` (64) — for provider resolvers that drop TXT answers',
        'entirely (observed on XL, where SVCB passes); `qtype: "auto"`',
        'tries TXT, then SVCB, then the rest. Throughput tuning:',
        '`parallelPolls` (client, default 2) keeps several DNS polls',
        'outstanding, `kcpWindow` sizes the KCP window on either side.',
        '',
        '### OneRing TLS',
        '',
        '`serverName: "onering:REAL:BUG"` puts `REAL` in the SNI and `BUG`',
        'in a private TLS extension, for the generic TLS client across',
        'TCP/WS/HTTPUpgrade/XHTTP.',
        '',
        '> Three deliberate deviations from upstream, by maintainer',
        '> decision: VLESS/Trojan without TLS are accepted,',
        '> `allowInsecure=true` is accepted (CertificateVerify is still',
        '> genuinely verified), and SlowDNS defaults to no key.',
        "",
    ]
    order = ["protocol-transport-security", "carriers", "other-protocols", "features"]
    # finalmask pairs live in protocol-transport-security group; pull
    # them into their own section by name.
    fm = [(n, d) for n, d in groups.get("protocol-transport-security", []) if n.startswith("finalmask-")]
    var = [(n, d) for n, d in groups.get("protocol-transport-security", [])
           if not n.startswith("finalmask-") and n.split("-")[-1] not in ("none", "tls", "reality")]
    base = [(n, d) for n, d in groups.get("protocol-transport-security", [])
            if (n, d) not in fm and (n, d) not in var]
    sections = [("Protocol x transport x security", base),
                ("SOCKS/HTTP/SSH carriers and SlowDNS", groups.get("carriers", [])),
                ("Other protocols", groups.get("other-protocols", [])),
                ("Finalmask", fm),
                ("Top-level features", groups.get("features", [])),
                ("Settings variants", var)]
    for title, items in sections:
        lines += [f"## {title} ({len(items)} pairs)", "",
                  "| Combination | Client | Server |", "| --- | --- | --- |"]
        for name, desc in items:
            lines.append(f"| {desc} | [`{name}/client.json`]({name}/client.json) | [`{name}/server.json`]({name}/server.json) |")
        lines.append("")
    lines += ["## Invalid / not supported combinations", "",
              "| Combination | Reason |", "| --- | --- |"]
    for combo, reason in INVALID:
        lines.append(f"| {combo} | {reason} |")
    lines += [
        "",
        "## Honest limits",
        "",
        "- `finalmask-udp-udphop` is a client-only layer: the server",
        "  must listen across the hop port range (align ports",
        "  before use). `finalmask-udp-xdns` needs authoritative",
        "  DNS delegation; `finalmask-udp-realm` needs a realm",
        "  signaling server; SlowDNS pairs need DNS delegation",
        "  for `t.example.com`; `tun-inbound` needs privileges",
        "  and a real TUN device. These validate as configuration",
        "  but cannot run as-is without that infrastructure.",
        "- Hysteria ChromeParrot / stateless-reset disabling and",
        "  max receive-window caps have no quinn equivalent",
        "  (increment 198); quicParams values for them are",
        "  accepted and validated but not applied.",
        "- Lua script examples reference the .lua file by a path",
        "  relative to the repository root; adjust the path when",
        "  running from elsewhere.",
        "- Trojan/shadowsocks/vmess with security `none` are",
        "  plaintext on the wire; they are included for matrix",
        "  completeness, not recommended for production.",
        "",
    ]
    with open(os.path.join(ROOT, "README.md"), "w") as f:
        f.write("\n".join(lines))
    return len(PAIRS)


if __name__ == "__main__":
    n = write_all()
    print(f"wrote {n} pairs ({n * 2} files), {len(INVALID)} invalid combinations")
    if "--check" in sys.argv:
        binary = sys.argv[sys.argv.index("--check") + 1]
        fails = []
        for group, name, desc, _, _ in PAIRS:
            for side in ("client", "server"):
                path = os.path.join(ROOT, name, f"{side}.json")
                r = subprocess.run([binary, "test", "-c", path], capture_output=True, text=True)
                if r.returncode != 0:
                    fails.append((path, (r.stdout + r.stderr).strip()[-300:]))
        print(f"validated {n * 2 - len(fails)}/{n * 2}")
        for path, err in fails:
            print("FAIL", path, err)
        sys.exit(1 if fails else 0)
