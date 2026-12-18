<?php
declare(strict_types=1);

namespace Deatil\JWT\Tests;

use PHPUnit\Framework\TestCase;
use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\PublicKeyLoader;

use DateTimeImmutable;
use Deatil\JWT\Facade;
use Deatil\JWT\Signer\Rsa\PS256;
use Deatil\JWT\Signer\Rsa\PS384;
use Deatil\JWT\Signer\Rsa\PS512;
use Deatil\JWT\Key\InMemory;
use Deatil\JWT\Key\RsaKey;

class PssTokenTest extends TestCase
{
    public function testPS256Check(): void
    {
        $signer = new PS256();
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4f5wg5l2hKsTeNem/V41
fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7
mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBp
HssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2
XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3b
ODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy
7wIDAQAB
-----END PUBLIC KEY-----";

        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJQUzI1NiJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.PQcvzBEnuMtXYabbyhOHvyEFrZXPrGhQ00hsVK-AqlTIBz9y18OmH-k1NtcpSEOc2_0PjIhw1Gvyc--6FeFim-9iA-zIaxc9grk7_7-dO_69yBzSatcVcKm0tc2UvchgKVdKnsBWr-s5R5Ks_QJ0GyxN1HY724HrGnplxEDH2uszu6kPsWmRRVXMravIXKiJmQihKLn-2TfO_YL34go9nT3Lgpe30k4pwrqD63ak8IHpG3Gqx2_YSkPI0vbvzQfg-DlT3h1_mg3Zm3xFMV73NnBK_hndOp7KvPpMrTE1C_OIcWyTTLgDjOmdne1inNG73KTEHxUZsjsvBORUgYf8gA";

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }
    
    public function testPS256Check2(): void
    {
        $signer = new PS256();
        $prikey = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDh/nCDmXaEqxN4
16b9XjV8acmbqA52uPzKbesWQRT/BPxEO2dKAURk5CkcSBDskvfzFR9TRjeDppjD
1BPSEnuYKnP0SvmotoxcnBnHMfMBqGV8DSJyppu8k4y9C3MPq5C/rA8TJm0NNaJC
L0BfAGkeyw+elgYifbRlm42VfYGsKVyIeEI9Qghk5Cf8yapMPfWNLKOhChXsyGEx
MBMonHZeseFH7UNwonNAFJMAaelhVqqmwBFqn6fBGKmvedRO7HIaiEFNKaMna6xJ
5Bccjds4MhF7UC5PIdx4Bt7CfxvjrbIRYoBF2l30CNBblIhU992zPkHoaVhDkt1g
q3OdO7LvAgMBAAECggEBALCJrWTv7ahnZ3efpqAIBuogTVBd8KaHjVmokds5jehF
AbdfXClwYfgaT477MNVNXYmzN1w63sTl0DIxqiYRMCFHEHuGUg6cQ3tYqb50Y2sp
G9XTANTlF4UxEeDfX8ue7xz7kG8aNlf6TL084iEUVgmrAJGWikZJQjGZWPmtKC3O
TeJY5Bev5qHVuMRe+XEM5aQc3ph+lXlOF0Qp0Eg8YRWprrev2faH6prMqu2JGomo
ac6sfM4QJhtEViF7Gw0XPthPTbF19IefuAwi9psMM/9CnQ+MTWN2i6IxoUdicsFu
C+Wdlb3K5V/+uldNSr+ePEhcya+YTLK9IOcVwWKQHykCgYEA8XvuEribf+t0ZPtf
xr+DC9nZHXbVoFx0/ARpSG+P/fp3Hn3rO9iYQ6OtZ9mEXTzf+dhYTaRWq6PbCOz6
i0It+J8QSBdxU9OcQ4871mDe41IvSc1CCGMW4PeIYtNQEK0zrqhN7SMtKyUd7yAs
YRCrIzMc7NjE2qJvFw5kh7xC3Q0CgYEA75Qjn5daNYSAOa/ILdOs5J/8oIaO27RN
K/fSKm/btsMsyum8+YP/mWmm1MXBzG9WEKzZv5yEKOWCEVJYVsFQsGt9yLYW2WIK
U5UxiuU0F1RImF/dphIbYOh7oGC3WfYKk2f+K7ftjc196ZkEkDuE2Xh1h75/67Mz
ztx1DbXj6OsCgYBcDRfFfyWXb5Og4smxo1M680H2H1RzmorlfnD7sbs733wE3Y8L
8xanwf7Z9WqleA0Q2k1e22RGbWGTV3JyHzoS6d90+6qxf5qzjigLIkYUdUGdambf
d5ZDD1ioA1Ej6kInM/TwjlYreiyc+LCyF36FHnjKOB9iEEU0jsH3k+YRCQKBgHMV
LPuHX6zfhhyvxK/Gw4FbHKYbnNoKxRs+wvThoKAtJwIdv0n4TzppVttUV2CVhrkh
3sM9MvrWLGGXtZmO6Oyl5dkZJuarQpydyRuYOCqQsQKI4lbY0c/+PQxwCQMsvi3K
wXxMsM7yC+6/M0L5ZDp2s7ZOGvKktVlD6vJ4Eg+bAoGARnGGprSBW8dAb/s53r0p
aPh4k/bySrXdGEprLwk6g3S8+aylcmjUdjcIq4dEb4A/nv12dx1Sc4y99c62R0zi
+TT6FYBIFDMz3HNVzO0Jr6SgC6CNVotL0D725CioR5U1NyTHHRLZth69HLuEZCZQ
lPJCbePXMRRHmOl1svzcVuo=
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4f5wg5l2hKsTeNem/V41
fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7
mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBp
HssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2
XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3b
ODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy
7wIDAQAB
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, RsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
        // self::assertSame("joe", $token->toString());
    }

    public function testPS384Check(): void
    {
        $signer = new PS384();
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9iq38O1xjiku4Dx4u419
3fMVxmzqM9Ql4EQ7Zttp0Grcxqk28j7gtNgHvztsyoGT+NbQU+ji1rLgr0VNKRPg
AtDABb8g9I4NqqTsj+GHuYQRewxZNKEHlajBI+KeE9OiYXmDMN5g9U66PZOdTFws
v37ENMJ81WCYduHIzKzOS4tFzShkTtGi4wEAqJ42TXm1/0Pf16j+MIyci/27cEi7
rHXnb/9xmF9KEwZA24g3uCbt5uK10jdmkcidoLPHP+cZ9ayvN65ta8B/juiwzkn6
uuk8YRF798dsPnNqloIge/Mm6N+RmzGSjlqfqQQg4dQn6eU706Azo/CdRPNXnf8U
TQIDAQAB
-----END PUBLIC KEY-----";

        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJQUzM4NCJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.faZwvDtojLESWQOGg9MXc9qezX_aPOD9Tl2MPYRUn59fT3ofJX7-lnJYD52vlIhdjwaH2sD96HZS23XJjsovckQMG6x5X8tByZNiE13avs72xod_0WXx-jWjjXc0ftR7ILpLu4NeoNINQvBZY1k4IdqFmp85Lkh6wFtjWm3t_6Fl7OiNSR7JoEp3JIquC-5xRrJZ3Gan3ZrXXQ0UyzkEINMiUW0Up_8G37ixF4U-1-pu5oofp5sOYW1SmmxMlE43j1SW68x8YppUy3yibC1D8h9sRYeBZdEgweZRDOhkfvxnDl82ls2GH7z1igYs_-xUYHAI1iT5DNsJY0UijxJlIw";

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }
    
    public function testPS384Check2(): void
    {
        $signer = new PS384();
        $prikey = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD2Krfw7XGOKS7g
PHi7jX3d8xXGbOoz1CXgRDtm22nQatzGqTbyPuC02Ae/O2zKgZP41tBT6OLWsuCv
RU0pE+AC0MAFvyD0jg2qpOyP4Ye5hBF7DFk0oQeVqMEj4p4T06JheYMw3mD1Tro9
k51MXCy/fsQ0wnzVYJh24cjMrM5Li0XNKGRO0aLjAQConjZNebX/Q9/XqP4wjJyL
/btwSLusdedv/3GYX0oTBkDbiDe4Ju3m4rXSN2aRyJ2gs8c/5xn1rK83rm1rwH+O
6LDOSfq66TxhEXv3x2w+c2qWgiB78ybo35GbMZKOWp+pBCDh1Cfp5TvToDOj8J1E
81ed/xRNAgMBAAECggEBAOr/9QGHa3RvVFS05f0GIjaULSF0MFCyIkZqXNrgc6+H
lKQCPnYcGKAL67lfnYflE8HmMJMqLAMSWPR5kCO62YtWhTn3MBrG0b0qHLtubgdo
UNfK/g4D/B2fMGJ1oLsEumubeOZaJO2J7rmCBhQzmnRlLCHB2TJKOMKk4PCjt3zc
5K33aFNf3N+NvnbsD38WeKXnOx6bIRJhPSqkS+Ck0NmHr0d7Ga9qoiH3/AAIcjoE
Lzs3Don6+v7tAOqH9tfhhWY9E05O8dJH+vDlktRq9ctCXQaOK2UqLsYENPIPgtFj
cys5/2U5OsmmgltPPCyZkdCEkdY+BTMnlNncpUznFwECgYEA/+Z0f7N4C77RH247
4nAR3eRRu9HsuRQeHsbg0X/ARHvJCZ6dwPGj7n2XkTVg/cI7IJUxcoKMBKzvfAP3
rVQ9JVpSliyuJcJ4IW/xxBDVMR/9T4uD4ht4BzjppCW5ffPSGGTPViUrmcorbVj/
UhrV/BC2G/IXFkBedpw72JIGnX0CgYEA9kNKtS33iILtID0871c8Pi+q0xABPipJ
Ax1G+9M7nYM6vAGwHflil4Shg8S1g5IFn9p2zu+WaXbT3JfvgVAkEPS0+pHXcXEa
WraF6Pvbbw1xSMPla23wezLMOvt+hTsQGRQCLa7ZCyruvghCHxvAbJawyuQKViEd
4Mw6QfEHSxECgYBHDKFD43xtJmnBpEWUNTGAvifDUiG7sU47lVROVn33hbbnqNZ7
/5tYWB6A/qUTT55DCalU9dISakGD2UYnJcBkYpOThoxDh577Ca3CljnbDdqy/zV6
zc2hk7erD55UziGDDFpUvLVCWdN85Lze+vx2o90sHScz0mNn4zDqjICxsQKBgF/4
MXESDNlCTK63rruHP47sfKHsJs/XIsT37+XLl/v2XDlQXxYPTgDGSztSuXogudhm
Bs72R6OqDz50Z335gVSqSK0tkMxAy4h2gREetZE9p9w3m3yWR5V7YmPKBrBdKBTd
20t6TFMx1AByr3H4GrE2uIcY/345Qa+NZ1azW6hBAoGAT+7KzpWJw/jUWbgtEHlA
nJR05Iu4RPzXZh2D9xZHWZ6hIQMd8Eg/wI5/5xfoWbq3exhRODY4zVlmVwSSiiNG
7vS6P/BIYEM4q4Uv9+dPccUaVBP6Nf+u8CZUMPzvWMkXTHIhPKOoVhfRg8luzulJ
ccx6QUrMWw06MLxvvr+7bcs=
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9iq38O1xjiku4Dx4u419
3fMVxmzqM9Ql4EQ7Zttp0Grcxqk28j7gtNgHvztsyoGT+NbQU+ji1rLgr0VNKRPg
AtDABb8g9I4NqqTsj+GHuYQRewxZNKEHlajBI+KeE9OiYXmDMN5g9U66PZOdTFws
v37ENMJ81WCYduHIzKzOS4tFzShkTtGi4wEAqJ42TXm1/0Pf16j+MIyci/27cEi7
rHXnb/9xmF9KEwZA24g3uCbt5uK10jdmkcidoLPHP+cZ9ayvN65ta8B/juiwzkn6
uuk8YRF798dsPnNqloIge/Mm6N+RmzGSjlqfqQQg4dQn6eU706Azo/CdRPNXnf8U
TQIDAQAB
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, RsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
        // self::assertSame("joe", $token->toString());
    }

    public function testPS512Check(): void
    {
        $signer = new PS512();
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAx09z+/e41EKvclag75E1
jUOnmjTc1HWQkZca8YsaMg9dCaHh17mbAL3zoXAka+G9TfhBgukY8llVN0ILl4lY
mnzymGlJbXVtaGJr5s2uAvdgyHhQM+38/YnyfgKSwwXRM6aMRvUws92BX+N+/vg7
ZOKVMSmBRZ1JKj1+mi8jqc1laWgCb1pL1Fcb+TKZF2Tj70qctLqjhozto3BdFYUS
do4VJz1n3/RAQGllxLubSs8yNymYd/8HJsQqWqnFuZw99ZEpwbiv5eg8J7xzGoX9
/C2SmP2j4OCqrIT8uFGYX1k5rUmlep7vkck9hqr8E8I6KRb5V3uL4dCZBxX6xSUT
FeXq/gq/4mI3h/LhINVa3TxO0OVKHBPMNysTBhMi115l9N1Qcgm9k5xbDFhtimg+
2ZdzM3tXwwFL9eKjRrBjGIs66jHq6sxuerrR5kg3t2wmyEbkXBM/pwKzgqJrbD+O
BbOQYvlupk2ynjeXhdNO4zz/R5UN1C58gDRIVoWPyA8YVMZk+Yqa7RTQ8l7b/oQr
igG+7vChexe8w9FgLOgqV66xvhZHrMM5E66pfjJ9uFS/DMvRbHj2GpOsuWMLDzN/
hs0KiBaQIIv4F2vl/60Wzr+CwmqfXAv19kdCmIRw7zsu6ygm8cUsFmk5NiojY+F/
6t5Y7LwPPRAKY3HotqrvgAkCAwEAAQ==
-----END PUBLIC KEY-----";

        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJQUzUxMiJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.xhs6Uz78FiOMLdK-lAmrb1uURbZYFp2ZRztKYYYWAQ8ypnjHi8vzX19Nx-RmpgvY8ZUYd-Hk7jkyNHRyvb4MvZ2WiL3dq9gNaYZ38c_u75bMTvdI7LwCDzvHz2_6uG0_BRA4Jc-sopkSq7kRbYmuy_FBnLr8QjInPATb8Ly8Qkqc5wWSgNnOaFbpEH4kpVaSEgEIOD5QvGa5YVTEWrRzUKBdyB77WWfTyA8EbYMN1cchro-U0gyvdXyOXNYzdgJOn_0vtvMqEj3i22watZzpbl26PnhL35V93K91b2S4D8jicQaX4-ODJPkyNwwYFKAxT0NOTOVoYFYYUyeZfD7HI64Apr8jE7eY07vmg8B4jz6DSbmANFsvXejlP7i2WQ0WAkpmq9K-v6ir_BFrB4mSRkOq-Q34fFgciUM79DW0KSD-BD_oLcngx8G7p71u76cYELT17ng7Y8jAYzr912BV-2qNq5HBf6Ww2qkfYwbmZ7BxTuc8EbGjDoj0RL5DKWM4ZOogsLKSbcF9Q2FchUq4dv0EE0x_HDUqhKlI3z-k2bgM5SFCmanbmrwqDp3J4GABoR2ffyZ-ro0Re8QchpMcgXv8f5rYX4Bv55yMTAN8a5g4OSi96B6X1yubUbJE4h6MXn0xF2jvXjlNA_AzCYq2oRfAn6yOTbzJFnFxtBpk1Po";

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }
    
    public function testPS512Check2(): void
    {
        $signer = new PS512();
        $prikey = "-----BEGIN PRIVATE KEY-----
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
4Sch37xP432s5C2FSMEtEzVg6uum
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAx09z+/e41EKvclag75E1
jUOnmjTc1HWQkZca8YsaMg9dCaHh17mbAL3zoXAka+G9TfhBgukY8llVN0ILl4lY
mnzymGlJbXVtaGJr5s2uAvdgyHhQM+38/YnyfgKSwwXRM6aMRvUws92BX+N+/vg7
ZOKVMSmBRZ1JKj1+mi8jqc1laWgCb1pL1Fcb+TKZF2Tj70qctLqjhozto3BdFYUS
do4VJz1n3/RAQGllxLubSs8yNymYd/8HJsQqWqnFuZw99ZEpwbiv5eg8J7xzGoX9
/C2SmP2j4OCqrIT8uFGYX1k5rUmlep7vkck9hqr8E8I6KRb5V3uL4dCZBxX6xSUT
FeXq/gq/4mI3h/LhINVa3TxO0OVKHBPMNysTBhMi115l9N1Qcgm9k5xbDFhtimg+
2ZdzM3tXwwFL9eKjRrBjGIs66jHq6sxuerrR5kg3t2wmyEbkXBM/pwKzgqJrbD+O
BbOQYvlupk2ynjeXhdNO4zz/R5UN1C58gDRIVoWPyA8YVMZk+Yqa7RTQ8l7b/oQr
igG+7vChexe8w9FgLOgqV66xvhZHrMM5E66pfjJ9uFS/DMvRbHj2GpOsuWMLDzN/
hs0KiBaQIIv4F2vl/60Wzr+CwmqfXAv19kdCmIRw7zsu6ygm8cUsFmk5NiojY+F/
6t5Y7LwPPRAKY3HotqrvgAkCAwEAAQ==
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, RsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
        // self::assertSame("joe", $token->toString());
    }

    public function testRsaSha256Check(): void
    {
        $pubkeyPEM = "-----BEGIN PUBLIC KEY-----
MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ
7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wP
EyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7Mhh
MTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3b
ODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
-----END PUBLIC KEY-----";
        $msg = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJmb28iOiJiYXIifQ";
        $signed = base64_decode("PPG4xyDVY8ffp4CcxofNmsTDXsrVG2npdQuibLhJbv4ClyPTUtR5giNSvuxo03kB6I8VXVr0Y9X7UxhJVEoJOmULAwRWaUsDnIewQa101cVhMa6iR8X37kfFoiZ6NkS+c7henVkkQWu2HtotkEtQvN5hFlk8IevXXPmvZlhQhwzB1sGzGYnoi1zOfuL98d3BIjUjtlwii5w6gYG2AEEzp7HnHCsb3jIwUPdq86Oe6hIFjtBwduIK90ca4UqzARpcfwxHwVLMpatKask00AgGVI0ysdk0BLMjmLutquD03XbThHScC2C2/Pp4cHWgMzvbgLU2RYYZcZRKr46QeNgz9w==");

        $pubkey = PublicKeyLoader::loadPublicKey($pubkeyPEM);
        assert($pubkey instanceof RSA);

        $public = $pubkey->withHash('sha256')
            ->withMGFHash('sha256')
            // ->withPssSaltLengthAuto(false)
            ->withPadding(RSA::SIGNATURE_PSS);
        $sig = $public->verify($msg, $signed);

        self::assertTrue($sig);
    }

    public function testPS256Check3(): void
    {
        $signer = new PS256();
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ
7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wP
EyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7Mhh
MTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3b
ODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
-----END PUBLIC KEY-----";

        $tokenStr = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJmb28iOiJiYXIifQ.PPG4xyDVY8ffp4CcxofNmsTDXsrVG2npdQuibLhJbv4ClyPTUtR5giNSvuxo03kB6I8VXVr0Y9X7UxhJVEoJOmULAwRWaUsDnIewQa101cVhMa6iR8X37kfFoiZ6NkS-c7henVkkQWu2HtotkEtQvN5hFlk8IevXXPmvZlhQhwzB1sGzGYnoi1zOfuL98d3BIjUjtlwii5w6gYG2AEEzp7HnHCsb3jIwUPdq86Oe6hIFjtBwduIK90ca4UqzARpcfwxHwVLMpatKask00AgGVI0ysdk0BLMjmLutquD03XbThHScC2C2_Pp4cHWgMzvbgLU2RYYZcZRKr46QeNgz9w";

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("bar", $token->claims()->get('foo'));
    }

    public function testPS384Check3(): void
    {
        $signer = new PS384();
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ
7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wP
EyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7Mhh
MTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3b
ODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
-----END PUBLIC KEY-----";

        $tokenStr = "eyJhbGciOiJQUzM4NCIsInR5cCI6IkpXVCJ9.eyJmb28iOiJiYXIifQ.w7-qqgj97gK4fJsq_DCqdYQiylJjzWONvD0qWWWhqEOFk2P1eDULPnqHRnjgTXoO4HAw4YIWCsZPet7nR3Xxq4ZhMqvKW8b7KlfRTb9cH8zqFvzMmybQ4jv2hKc3bXYqVow3AoR7hN_CWXI3Dv6Kd2X5xhtxRHI6IL39oTVDUQ74LACe-9t4c3QRPuj6Pq1H4FAT2E2kW_0KOc6EQhCLWEhm2Z2__OZskDC8AiPpP8Kv4k2vB7l0IKQu8Pr4RcNBlqJdq8dA5D3hk5TLxP8V5nG1Ib80MOMMqoS3FQvSLyolFX-R_jZ3-zfq6Ebsqr0yEb0AH2CfsECF7935Pa0FKQ";

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("bar", $token->claims()->get('foo'));
    }

    public function testPS512Check3(): void
    {
        $signer = new PS512();
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIIBCgKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ
7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wP
EyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7Mhh
MTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3b
ODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQAB
-----END PUBLIC KEY-----";

        $tokenStr = "eyJhbGciOiJQUzUxMiIsInR5cCI6IkpXVCJ9.eyJmb28iOiJiYXIifQ.GX1HWGzFaJevuSLavqqFYaW8_TpvcjQ8KfC5fXiSDzSiT9UD9nB_ikSmDNyDILNdtjZLSvVKfXxZJqCfefxAtiozEDDdJthZ-F0uO4SPFHlGiXszvKeodh7BuTWRI2wL9-ZO4mFa8nq3GMeQAfo9cx11i7nfN8n2YNQ9SHGovG7_T_AvaMZB_jT6jkDHpwGR9mz7x1sycckEo6teLdHRnH_ZdlHlxqknmyTu8Odr5Xh0sJFOL8BepWbbvIIn-P161rRHHiDWFv6nhlHwZnVzjx7HQrWSGb6-s2cdLie9QL_8XaMcUpjLkfOMKkDOfHo6AvpL7Jbwi83Z2ZTHjJWB-A";

        $token = Facade::parse($signer, $tokenStr, RsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("bar", $token->claims()->get('foo'));
    }
}
