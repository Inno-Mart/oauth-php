# Вход через Inno-ID для PHP и Laravel

Кнопка «Войти через Inno-ID» в вашем приложении: OAuth 2.0 и OpenID Connect,
код авторизации + PKCE, токены ES256. PHP 8.2+.

Подключите репозиторий в `composer.json`:

```json
"repositories": [{ "type": "vcs", "url": "https://github.com/Inno-Mart/oauth-php" }]
```

```sh
composer require innomart/oauth
```

Создайте приложение в кабинете разработчика Inno-ID и укажите в нём адрес возврата (redirect URI).

## Laravel

Провайдер подключается сам. В `.env`:

```dotenv
INNOID_CLIENT_ID=...
INNOID_CLIENT_SECRET=...
INNOID_REDIRECT_URI=https://example.com/auth/innoid/callback
INNOID_POST_LOGOUT_REDIRECT_URI=https://example.com/
```

Маршруты (префикс `auth/innoid`, меняется в `config/innoid.php`,
`php artisan vendor:publish --tag=innoid-config`):

| Маршрут | Что делает |
|---|---|
| `GET login` (`innoid.login`) | отправляет в Inno-ID |
| `GET callback` | завершает вход, событие `SignedIn` |
| `POST logout` | выход из приложения и из Inno-ID |
| `POST backchannel` | OIDC back-channel logout, если он настроен для приложения, событие `SignedOut` |

Найдите или создайте пользователя в слушателе:

```php
use InnoId\Laravel\Events\SignedIn;

Event::listen(function (SignedIn $e) {
    $e->user = User::updateOrCreate(
        ['innoid_sub' => $e->claims->subject],
        ['name' => $e->claims->name, 'email' => $e->claims->email],
    );
});
```

## Без Laravel

```php
$id = new InnoId\Client(new InnoId\Config(
    clientId: getenv('INNOID_CLIENT_ID'),
    clientSecret: getenv('INNOID_CLIENT_SECRET'),
    redirectUri: 'https://example.com/auth/callback',
));

[$url, $pending] = $id->authorizationUrl();
$_SESSION['innoid'] = $pending->toArray();
header('Location: '.$url);

// callback
[$tokens, $claims] = $id->exchange($_GET, InnoId\Pending::fromArray($_SESSION['innoid'] ?? null));
```

По умолчанию запрашиваются `openid`, `profile` и `email`. Другие права укажите в `scopes`
и включите у приложения: `phone` — телефон, `offline_access` — refresh-токен.

Ещё: `refresh()`, `userinfo()`, `logoutUrl()`, `revoke()`, `verifyLogoutToken()`.
Ошибки — `InnoId\InnoIdException` (`oauthError` содержит код OAuth, например `access_denied`).

```sh
composer install && vendor/bin/phpunit
```

## Лицензия

[MIT](LICENSE)
