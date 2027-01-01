<?php

namespace InnoId;

/** The app as registered in Inno-ID. */
final class Config
{
    public const DEFAULT_ISSUER = 'https://id.innomart.uz';

    /**
     * @param string        $clientId     from the developer cabinet
     * @param string|null   $clientSecret null for public clients (SPA, mobile)
     * @param string        $redirectUri  one of the client's redirect URIs
     * @param list<string>  $scopes       openid, profile and email by default; add phone, or offline_access for a refresh token
     */
    public function __construct(
        public readonly string $clientId,
        public readonly ?string $clientSecret = null,
        public readonly string $redirectUri = '',
        public readonly string $issuer = self::DEFAULT_ISSUER,
        public readonly array $scopes = ['openid', 'profile', 'email'],
        public readonly string $postLogoutRedirectUri = '',
    ) {
    }

    public function issuer(): string
    {
        return rtrim($this->issuer, '/');
    }
}
