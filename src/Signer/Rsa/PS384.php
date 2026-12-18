<?php

declare (strict_types = 1);

namespace Deatil\JWT\Signer\Rsa;

use phpseclib4\Crypt\Rsa;

/**
 * Signer for RSA-PSS SHA-384
 */
final class PS384 extends RsaSinger
{
    /**
     * {@inheritdoc}
     */
    public function getAlgorithmId(): string
    {
        return 'PS384';
    }

    /**
     * {@inheritdoc}
     */
    public function getSignType(): int
    {
        return RSA::SIGNATURE_PSS;
    }

    /**
     * {@inheritdoc}
     */
    public function getAlgorithm(): string
    {
        return 'sha384';
    }
}
