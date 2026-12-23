# encryption-systems
## Cybersecurity Assignment on Encryption Systems

This is a small web app that uses one of the following four encryption algorithms 
to encrypt and decrypt plaintext and ciphertext respectively.
The algorithms are:
* AES
* DES
* 3DES
* RSA-OEAP

## How to use

Usage is straightforward as you enter your secret key or passphrase or your private 
and public keys (depends on the algorithm) at the key section and subsequently 
use either the Encrypt or Decrypt option by inputting your plaintext or ciphertext
respectively. 

## Included files

* index.html - Basic file structure
* style.css - Styling
* app.js - Algorithms for encryption and decryption
* crypto-js.min.js - A workaround used because the browser was blocking CryptoJS causing
  errors when trying to use DES and 3DES algorithms.
