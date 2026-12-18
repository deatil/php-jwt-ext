<?php

declare (strict_types = 1);

namespace Deatil\JWT\Signer\Rsa;

use Deatil\JWT\Contracts\Key;
use Deatil\JWT\Signer\BaseSigner;

use phpseclib4\Crypt\RSA;
use phpseclib4\Crypt\PublicKeyLoader;

use function assert;

abstract class RsaSinger extends BaseSigner
{
    public function createSignature(string $payload, Key $key): string
    {
        $prikey = PublicKeyLoader::loadPrivateKey($key->getContent(), $key->getPassphrase() ?? null);
        assert($prikey instanceof RSA);

        $private = $prikey->withHash($this->getAlgorithm())
            ->withMGFHash($this->getAlgorithm())
            ->withPadding($this->getSignType());
        $sig = $private->sign($payload);
        return $sig;
    }

    public function verifySignature(string $expected, string $payload, Key $key): bool
    {
        $pubkey = PublicKeyLoader::loadPublicKey($key->getContent());
        assert($pubkey instanceof RSA);

        $public = $pubkey->withHash($this->getAlgorithm())
            ->withMGFHash($this->getAlgorithm())
            ->withPadding($this->getSignType());
        $sig = $public->verify($payload, $expected);
        return $sig;
    }
    
    abstract public function getSignType(): int;
    
    abstract public function getAlgorithm(): string;
}