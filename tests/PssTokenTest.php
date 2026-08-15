<?php
declare(strict_types=1);

namespace Deatil\JWT\Tests;

use PHPUnit\Framework\TestCase;

use DateTimeImmutable;
use Deatil\JWT\Facade;
use Deatil\JWT\Signer\Rsa\PS256;
use Deatil\JWT\Signer\Rsa\PS384;
use Deatil\JWT\Signer\Rsa\PS512;
use Deatil\JWT\Key\InMemory;
use Deatil\JWT\Key\RsaKey;

class PssTokenTest extends TestCase
{
    // phpseclib3 verify have not use 'pss_salt_length_auto' set,
    // so pss can not check std token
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

        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJQUzI1NiJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.3UEXZ9-Wc734qhJdSbZurHBMBvNkbtXzFxElrue1Utz60VJCFgOH8NWJ6JreDuk8sOLQETCM1G8Hx4kLZ5BJBGS_KCfqIQKAZok4PWIQ2oMtU0brZxouxpAupFOsLniGbQY_KgD9wf4GzX-IpSyzRV50CEdXOTMW3soI8hGZ_x5PQLGtRY9d7ITmZNhgGgWwZTMYAPTNij8K9jpgWNzie6Kt5EkiWjYYsXDEJUDTK-77KLBDdpH07B_K4Si3oNylfVB3nVgqALUz5DMAnYMCyFAZwVSYB8CM-g7odRcXKlwhfncjNmn-aFahM0sFflyIe3n9vE896gTjMP9SAQdQWA";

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

        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJQUzM4NCJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.P0mJu7Ft5QPx4wduKtpkkaKrFwFO52vKKxUQp5on87O18aPt5P7iR3E5xJQtNiJbMYqX07JQU5OQ1nRrrv-ga00F61Zz5HbMF4BU8b7ixViCLnIvovohGCv5_hREQ9zknbg28H_p-htiyn46pzuriphUwIZ_oMjQWjGq1FjkLsn4oZke6aNLm-sDmYKFsv9BYf_dCQsx9nLGLWNjvtWbCzgxCk3q4deoV4hgU6W3nUUKx9Se3xrJMRISh_MG6fnLyCQ5C5S508vdWJJ5_PT1vpcu05CITry_1dIxCe9Hlf4shYt_ctKoDz9E9iSX5S4WNau0Nib7fcOKrQe_Z_W3ug";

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

        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJQUzUxMiJ9.eyJpc3MiOiJqb2UiLCJleHAiOjEzMDA4MTkzODAsImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.B1jdZY3WIYh20jvjGEd_KTxMUrYmjRzGMsfSlXlpDaPUzNMUy7hhqCmSWHLUuROMQGrzZw4on3Dycp4RNBjOcqlCv0FT7cNKRwICwA3goOlfJ5D1Wnyt22SFrBcqyH0Ju-uv0B8QB6WjUdWhZIWR2u9esO3u2bcT3Z4ZL_1x01IveFPWLJpzzxKNL66MX376afv9t8fe19uTyLruT60t3tR3uAOoFxuEIVvzhGjSBPB124CZMf1SSAKwZ6sbm22OrhBIOqw9adYmWqqXjYCvbztp985joAJiYm2gPY3Zr7PXXyoR6h-_jSABjFiGkFoULljfTui8voAqFo3XphWcmNGylYIKlx2DQXofZ9iY9lhFHeGvuW2rgdKR07VLOiJlRoZZ9gHeVEvt2z8RQ4eXMoDKe2Cc40KV1L9fnpsTFFzqEh3ebl5g5DX0snGGWjp6egnPucvyTUwVwDTMwdgCmFcKgQeAgHBetdmUJQ2aMknFyokTsap8lijbeQGsYPh5kltRAUfuwzo3f3uNyhEHiFuHH0-ZItNOijD6F2-5aK3eOJof9o5QTskb8LyPosKaGnvFI6YcGy70SIPjtXNQRG6_y6i4BHaqv6HnHfKvUyDGO2Oa3fJzKIGReFXOhE-ZgPmOCVInE_VCDr0Az56kHQavEpzj63h8X0Q-LumPGX8";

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
    }

}
