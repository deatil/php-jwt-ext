<?php

declare (strict_types = 1);

namespace Deatil\JWT\Key;

use Deatil\JWT\Contracts\Key;
use Deatil\JWT\Key\InMemory;
use phpseclib3\Crypt\PublicKeyLoader;

final class EddsaKey
{
    public static function parsePrivateKeyPEM($key, $password = false): Key
    {
        $prikey = PublicKeyLoader::loadPrivateKey($key, $password);
        $newkey = $prikey->withPassword(false)->toString('libsodium');

        return InMemory::plainText($newkey);
    }

    public static function parsePublicKeyPEM($key): Key
    {
        $prikey = PublicKeyLoader::loadPublicKey($key);
        $newkey = $prikey->toString('libsodium');

        return InMemory::plainText($newkey);
    }
}
