<?php
declare(strict_types=1);

namespace Deatil\JWT\Tests;

use PHPUnit\Framework\TestCase;

use DateTimeImmutable;
use Deatil\JWT\Parser;
use Deatil\JWT\Facade;
use Deatil\JWT\Validator;
use Deatil\JWT\Signer\Ecdsa\ES256;
use Deatil\JWT\Signer\Ecdsa\ES384;
use Deatil\JWT\Signer\Ecdsa\ES512;
use Deatil\JWT\Signer\Ecdsa\ES256K;
use Deatil\JWT\Key\InMemory;
use Deatil\JWT\Key\EcdsaKey;

use const PHP_EOL;

class EcdsaTokenTest extends TestCase
{
    public function testES256Check(): void
    {
        $pubkey  = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETpIfMi7oTcpgtbeQ0kulzYlAKLQS
t1pfOGUHtHvce8MEssueOxCHWJKql/sJ+JrJSfqOu5AWlDqGqp77ZA7JCw==
-----END PUBLIC KEY-----";
        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJmb28iOiJiYXIifQ.WDolEPRIhE9t5azDM_iepn9ezk0dIuExOKFYFAdVS1QC3iOyWM__4ZEAiLgCkGuaPo0ftVQCsCYItjKgVZHgGQ";

        $signer = new ES256();

        $token = (new Parser())->parse((string) $tokenStr);
        self::assertSame('bar', $token->claims()->get('foo'));

        $validation = new Validator();
        $verify = $validation->verify($token, $signer, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertTrue($verify);
    }

    public function testES256Check2(): void
    {
        $signer = new ES256();
        $prikey = "-----BEGIN PRIVATE KEY-----
MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg/DkEwUlK8nWyB30J
RyxjU42bu//wSrGj2szLE/ybKMqgCgYIKoZIzj0DAQehRANCAAROkh8yLuhNymC1
t5DSS6XNiUAotBK3Wl84ZQe0e9x7wwSyy547EIdYkqqX+wn4mslJ+o67kBaUOoaq
nvtkDskL
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETpIfMi7oTcpgtbeQ0kulzYlAKLQS
t1pfOGUHtHvce8MEssueOxCHWJKql/sJ+JrJSfqOu5AWlDqGqp77ZA7JCw==
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, EcdsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }

    public function testES384Check(): void
    {
        $pubkey  = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEzl47hn4Zf+CcpbMbmhMOH8SDl5XtISQ9
QCTg3AvHtyiUjBuTBoSi0D76NiGQHfSCu28kQK83oM8LTIwJxsxPaCF5wpuyXM7s
l+LET6C/HfkTbXO2VYxC/7K4E1qIVgN7
-----END PUBLIC KEY-----";
        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzM4NCJ9.eyJmb28iOiJiYXIifQ.GeAljd7NH1LQ363xqAb7G608EvXX3svYTMwjcmEVnTapGF7Y4puGIVW4TeXsMij9646Gi_HJ3ghAqgHvWh5CMyvQFOQThyVy7CVxhtrn3GFgse1Kz8wOd0_X_XtOvCsF";

        $signer = new ES384();

        $token = (new Parser())->parse((string) $tokenStr);
        self::assertSame('bar', $token->claims()->get('foo'));

        $validation = new Validator();
        $verify = $validation->verify($token, $signer, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertTrue($verify);
    }

    public function testES384Check2(): void
    {
        $signer = new ES384();
        $prikey = "-----BEGIN PRIVATE KEY-----
MIG/AgEAMBAGByqGSM49AgEGBSuBBAAiBIGnMIGkAgEBBDCKkU3/bJJS2nV+u4FS
gCLgcaNaDnyB7sEEhXvCLf4DJiLWplxb/lNdHKtEVbx828OgBwYFK4EEACKhZANi
AATOXjuGfhl/4JylsxuaEw4fxIOXle0hJD1AJODcC8e3KJSMG5MGhKLQPvo2IZAd
9IK7byRArzegzwtMjAnGzE9oIXnCm7JczuyX4sRPoL8d+RNtc7ZVjEL/srgTWohW
A3s=
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEzl47hn4Zf+CcpbMbmhMOH8SDl5XtISQ9
QCTg3AvHtyiUjBuTBoSi0D76NiGQHfSCu28kQK83oM8LTIwJxsxPaCF5wpuyXM7s
l+LET6C/HfkTbXO2VYxC/7K4E1qIVgN7
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, EcdsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }

    public function testES512Check(): void
    {
        $pubkey  = "-----BEGIN PUBLIC KEY-----
MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQB5SlzIESgK4L2JngDSaRUmzpQ+dRq
VP450M4VqKJo7+DE/1K8+LU85DGNYFjSKTBTWCs3M3U+kFnGgr2MfNHzdtAAsGWE
KQ4W+JQKN6yqLz1OcAc8BnzAzF91mGjwoJURLpNZldd0y1ucbL9EmyjqB0LmhokP
FW9ltEEMEvInnLkEKvI=
-----END PUBLIC KEY-----";
        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzUxMiJ9.eyJmb28iOiJiYXIifQ.AdHc_BALB2aBPnEl0FLQtOLgJLqmbxgF9npNd19TZTYwqHmZZ0_eizbagmjJVxpImzXSi-DYezLQDbwN_4iJrvlxAILX9SSrsHh0zbkJAjMAIJDMkZ7nfR7KgCNqvyT7JgEN41i6juk1n8uP3edFptYa1QxnLEG4v6_-NJdOl1xQVtZA";

        $signer = new ES512();

        $token = (new Parser())->parse((string) $tokenStr);
        self::assertSame('bar', $token->claims()->get('foo'));

        $validation = new Validator();
        $verify = $validation->verify($token, $signer, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertTrue($verify);
    }

    public function testES512Check2(): void
    {
        $signer = new ES512();
        $prikey = "-----BEGIN PRIVATE KEY-----
MIH3AgEAMBAGByqGSM49AgEGBSuBBAAjBIHfMIHcAgEBBEIAyYKP3zmWUSvKgv9B
YFSQ8SNvCUWQ+ac4o8xxVxQ0xJJYi5r86HoOcPafRhA08FpL5QsbH09t7SIb4/u3
SRoaHamgBwYFK4EEACOhgYkDgYYABAHlKXMgRKArgvYmeANJpFSbOlD51GpU/jnQ
zhWoomjv4MT/Urz4tTzkMY1gWNIpMFNYKzczdT6QWcaCvYx80fN20ACwZYQpDhb4
lAo3rKovPU5wBzwGfMDMX3WYaPCglREuk1mV13TLW5xsv0SbKOoHQuaGiQ8Vb2W0
QQwS8iecuQQq8g==
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQB5SlzIESgK4L2JngDSaRUmzpQ+dRq
VP450M4VqKJo7+DE/1K8+LU85DGNYFjSKTBTWCs3M3U+kFnGgr2MfNHzdtAAsGWE
KQ4W+JQKN6yqLz1OcAc8BnzAzF91mGjwoJURLpNZldd0y1ucbL9EmyjqB0LmhokP
FW9ltEEMEvInnLkEKvI=
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, EcdsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }

    public function testES256KCheck(): void
    {
        $pubkey  = "-----BEGIN PUBLIC KEY-----
MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEy8wuv6+fXodLPLfhxm132y1R8m4dkng7
tHe7N+sULV2Eth6AxEXQfd+E4nuceR21UNCvQKqxiYwCzVwIKcHe/A==
-----END PUBLIC KEY-----";
        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NksifQ.eyJmb28iOiJiYXIifQ.Xe92dmU8MrI1d4edE2LEKqSmObZJpkIuz0fERihfn65ikTeeX5zjpyAdlHy9ZSBX8N8sqmJy5fxBTBzV26WvIQ";

        $signer = new ES256K();

        $token = (new Parser())->parse((string) $tokenStr);
        self::assertSame('bar', $token->claims()->get('foo'));

        $validation = new Validator();
        $verify = $validation->verify($token, $signer, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertTrue($verify);
    }

    public function testES256KCheck2(): void
    {
        $signer = new ES256K();
        $prikey = "-----BEGIN PRIVATE KEY-----
MIGNAgEAMBAGByqGSM49AgEGBSuBBAAKBHYwdAIBAQQgxOKd7ezy1P7xuzAMzj/P
yj7AhgZv09A+vDzHo27pAN2gBwYFK4EEAAqhRANCAATLzC6/r59eh0s8t+HGbXfb
LVHybh2SeDu0d7s36xQtXYS2HoDERdB934Tie5x5HbVQ0K9AqrGJjALNXAgpwd78
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEy8wuv6+fXodLPLfhxm132y1R8m4dkng7
tHe7N+sULV2Eth6AxEXQfd+E4nuceR21UNCvQKqxiYwCzVwIKcHe/A==
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, EcdsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }

    public function testES256KCheck3(): void
    {
        $pubkey  = "-----BEGIN PUBLIC KEY-----
MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEy8wuv6+fXodLPLfhxm132y1R8m4dkng7
tHe7N+sULV2Eth6AxEXQfd+E4nuceR21UNCvQKqxiYwCzVwIKcHe/A==
-----END PUBLIC KEY-----";
        $tokenStr = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NksifQ.eyJmb28iOiJiYXIifQ.Xe92dmU8MrI1d4edE2LEKqSmObZJpkIuz0fERihfn65ikTeeX5zjpyAdlHy9ZSBX8N8sqmJy5fxBTBzV26WvIQ";

        $signer = new ES256K();

        $token = Facade::parse($signer, $tokenStr, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame('bar', $token->claims()->get('foo'));
    }

    public function testES256Check21(): void
    {
        $signer = new ES256();
        $prikey = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIBBDBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQe8rjycs6dyF1/fWd
0eQNrQICJxAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEHpJw4ytZ0XQDWGr
z9dq9WcEgaAfbnxQ4mS4xJ4EGPgRl/y6xitf/YNnTrfzg1OSVecyrAqupQMLUvKi
1YacEBqDu2C+6k1nJhvIW03KQj4TVrpuoAAJqfYXAY4RSkwyjDBR+If1rIngwe9T
PGHntn41M3KhMq4m89ZDTfvYR57i+snsjIE3TdlZBVTAUzZ97HNwnEe/7mNWWd6K
d8/DPwo1FA4CEgmbAcLURGO6S0V2bFUj
-----END ENCRYPTED PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETpIfMi7oTcpgtbeQ0kulzYlAKLQS
t1pfOGUHtHvce8MEssueOxCHWJKql/sJ+JrJSfqOu5AWlDqGqp77ZA7JCw==
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, EcdsaKey::parsePrivateKeyPEM($prikey, "123456"));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, EcdsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }

}
