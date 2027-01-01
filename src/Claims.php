<?php

namespace InnoId;

/** What Inno-ID says about the person (ID token or userinfo). */
final class Claims
{
    public readonly string $subject;
    public readonly ?string $sessionId;
    public readonly ?string $name;
    public readonly ?string $picture;
    public readonly ?string $email;
    public readonly bool $emailVerified;
    public readonly ?string $phone;
    public readonly bool $phoneVerified;
    public readonly ?string $locale;
    public readonly ?string $zoneinfo;
    /** @var list<string> sms, pwd, otp, hwk, mfa, … */
    public readonly array $amr;
    /** @param array<string,mixed> $raw */
    public function __construct(public readonly array $raw)
    {
        $this->subject = (string) ($raw['sub'] ?? '');
        $this->sessionId = $raw['sid'] ?? null;
        $this->name = $raw['name'] ?? null;
        $this->picture = $raw['picture'] ?? null;
        $this->email = $raw['email'] ?? null;
        $this->emailVerified = (bool) ($raw['email_verified'] ?? false);
        $this->phone = $raw['phone_number'] ?? null;
        $this->phoneVerified = (bool) ($raw['phone_number_verified'] ?? false);
        $this->locale = $raw['locale'] ?? null;
        $this->zoneinfo = $raw['zoneinfo'] ?? null;
        $this->amr = array_values((array) ($raw['amr'] ?? []));
    }
}
