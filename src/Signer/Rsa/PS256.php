<?php

declare (strict_types = 1);

namespace Deatil\JWT\Signer\Rsa;

use phpseclib4\Crypt\Rsa;

/**
 * Signer for RSA-PSS SHA-256
 */
final class PS256 extends RsaSinger
{
    /**
     * {@inheritdoc}
     */
    public function getAlgorithmId(): string
    {
        return 'PS256';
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
        return 'sha256';
    }
}
