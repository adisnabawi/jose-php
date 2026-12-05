# JOSE

PHP JOSE (JavaScript Object Signing and Encryption) implementation: JWT, JWS, JWE and JWK.

[![PHP Composer](https://github.com/adisnabawi/jose-php/actions/workflows/php.yml/badge.svg?branch=master)](https://github.com/adisnabawi/jose-php/actions/workflows/php.yml)

## Requirements

- PHP 8.0 or later (tested on 8.0 to 8.5)
- [phpseclib](https://phpseclib.com) 3.0.58 or later, installed by Composer
- The `openssl` extension (used by `JOSE_JWK::encode()`)

## Installation

```
composer require hailong/jose
```

## Supported algorithms

| | Supported | Not supported |
|---|---|---|
| JWS `alg` | `HS256` `HS384` `HS512` `RS256` `RS384` `RS512` `PS256` `PS384` `PS512` | `ES*` |
| JWE `alg` | `RSA1_5` `RSA-OAEP` `RSA-OAEP-256` `dir` | `A*KW`, `ECDH-ES*` |
| JWE `enc` | `A128CBC-HS256` `A256CBC-HS512` | `A128GCM` `A256GCM` |
| JWK `kty` | `RSA` (public keys) | `EC`, RSA private keys in `decode()` |

## Usage

Keys can be PEM strings, `JOSE_JWK` instances or phpseclib 3 key objects
(`phpseclib3\Crypt\RSA\PublicKey` / `PrivateKey`).

### JWT

#### Encoding

```php
$jwt = new JOSE_JWT(array(
    'foo' => 'bar'
));
$jwt->toString();
```

#### Decoding

```php
$jwt_string = 'eyJ...';
$jwt = JOSE_JWT::decode($jwt_string);
$jwt->claims; # => array('foo' => 'bar')
```

### JWS

#### Signing

```php
$private_key = file_get_contents('/path/to/private_key.pem');
$jwt = new JOSE_JWT(array(
    'foo' => 'bar'
));
$jws = $jwt->sign($private_key, 'RS256');
$jws->toString();
```

#### Verification

```php
$public_key = file_get_contents('/path/to/public_key.pem');
$jwt_string = 'eyJ...';
$jws = JOSE_JWT::decode($jwt_string);
$jws->verify($public_key, 'RS256'); # throws JOSE_Exception_VerificationFailed on failure
```

Always pass the expected algorithm as the second argument. For `HS*` algorithms it is
required, so a token cannot switch an RSA key into an HMAC secret.

```php
$jws->verify($shared_secret, 'HS256');
```

### JWE

#### Encryption

```php
$jwe = new JOSE_JWE($plain_text);
$jwe->encrypt($public_key, 'RSA-OAEP-256', 'A256CBC-HS512'); # default: 'RSA1_5', 'A128CBC-HS256'
$jwe->toString();
```

#### Decryption

```php
$jwt_string = 'eyJ...';
$jwe = JOSE_JWT::decode($jwt_string);
$jwe->decrypt($private_key);
$jwe->plain_text;
```

#### RSA-OAEP hash options

`RSA-OAEP` uses SHA-1 and `RSA-OAEP-256` uses SHA-256, as RFC 7518 specifies. If the other
party uses a different hash, pass it in `$options` to `encrypt()` or `decrypt()`:

```php
$options = array('oaep_hash' => 'sha256'); # 'mgf_hash' defaults to the same value
$jwe->encrypt($public_key, 'RSA-OAEP', 'A128CBC-HS256', $options);
$jwe->decrypt($private_key, $options);
```

### JWK

#### Encode

```php
use phpseclib3\Crypt\PublicKeyLoader;

$public_key = PublicKeyLoader::load(file_get_contents('/path/to/public_key.pem'));
JOSE_JWK::encode($public_key); # => JOSE_JWK instance

$private_key = PublicKeyLoader::load(file_get_contents('/path/to/private_key.pem'), $pass_phrase); # omit $pass_phrase if not encrypted
JOSE_JWK::encode($private_key); # => JOSE_JWK instance (includes 'd')

JOSE_JWK::encode($public_key, array('kid' => 'my-key')); # extra components
```

#### Decode

```php
$components = array(
    'kty' => 'RSA',
    'e' => 'AQAB',
    'n' => 'x9vNhcvSrxjsegZAAo4OEuo...'
);
JOSE_JWK::decode($components); # => phpseclib3\Crypt\RSA\PublicKey instance
```

RSA private keys are not supported by `decode()`.

#### JWK Set

```php
$jwks = new JOSE_JWKSet(array($jwk1, $jwk2));
$jwks->toString(); # => '{"keys":[...]}'
```

## Running the tests

```
composer install
composer test
```

## Copyright

Copyright &copy; 2013 Nov Matake & GREE Inc. See LICENSE for details.
