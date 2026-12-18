<?php

declare (strict_types = 1);

namespace Deatil\JWT\Signer\Rsa;

use phpseclib4\Crypt\Rsa;

/**
 * Signer for RSA-PSS SHA-512
 */
final class PS512 extends RsaSinger
{
    /**
     * {@inheritdoc}
     */
    public function getAlgorithmId(): string
    {
        return 'PS512';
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
        return 'sha512';
    }
}
