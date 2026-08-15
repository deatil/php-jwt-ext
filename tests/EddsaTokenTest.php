<?php
declare(strict_types=1);

namespace Deatil\JWT\Tests;

use PHPUnit\Framework\TestCase;

use DateTimeImmutable;
use Deatil\JWT\Facade;
use Deatil\JWT\Signer\Eddsa;
use Deatil\JWT\Signer\Ed25519;
use Deatil\JWT\Key\InMemory;
use Deatil\JWT\Key\EddsaKey;

class EddsaTokenTest extends TestCase
{
    public function testEddsaCheck(): void
    {
        $signer = new Eddsa();
        $prikey = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIEFMEZrmlYxczXKFxIlNvNGR5JQvDhTkLovJYxwQd3ua
-----END PRIVATE KEY-----";
        $pubkey = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAWH7z6hpYqvPns2i4n9yymwvB3APhi4LyQ7iHOT6crtE=
-----END PUBLIC KEY-----";

        $t      = new DateTimeImmutable();
        $claims = [
            "iss" => "joe",
            "exp" => $t->setTimestamp(1300819380),
            "http://example.com/is_root" => true,
        ];

        $token = Facade::sign($signer, $claims, EddsaKey::parsePrivateKeyPEM($prikey));
        $tokenStr = $token->toString();

        self::assertTrue(strlen($tokenStr) > 0);

        $token = Facade::parse($signer, $tokenStr, EddsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("joe", $token->claims()->get('iss'));
    }

    public function testEddsaCheck2(): void
    {
        $signer = new Ed25519();
        $pubkey = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAWH7z6hpYqvPns2i4n9yymwvB3APhi4LyQ7iHOT6crtE=
-----END PUBLIC KEY-----";

        $tokenStr = "eyJhbGciOiJFRDI1NTE5IiwidHlwIjoiSldUIn0.eyJmb28iOiJiYXIifQ.ESuVzZq1cECrt9Od_gLPVG-_6uRP_8Nq-ajx6CtmlDqRJZqdejro2ilkqaQgSL-siE_3JMTUW7UwAorLaTyFCw";

        $token = Facade::parse($signer, $tokenStr, EddsaKey::parsePublicKeyPEM($pubkey));
        self::assertSame("bar", $token->claims()->get('foo'));
    }

}
