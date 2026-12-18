<?php

declare (strict_types = 1);

namespace Deatil\JWT\Signer\Mldsa;

use Deatil\JWT\Contracts\Key;
use Deatil\JWT\Signer\BaseSigner;

use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\Exception\MLDSAInternalException;

final class MLDSA65 extends BaseSigner
{
    public function getAlgorithmId(): string
    {
        return 'ML-DSA-65';
    }

    /**
     * @throws MLDSAInternalException
     */
    public function createSignature(string $payload, Key $key): string
    {
        return Compat::mldsa65_sign($key->getContent(), $payload, '')->bytes();
    }

    /**
     * @throws MLDSAInternalException
     */
    public function verifySignature(string $expected, string $payload, Key $key): bool
    {
        return Compat::mldsa65_verify($key->getContent(), $expected, $payload, '');
    }
}