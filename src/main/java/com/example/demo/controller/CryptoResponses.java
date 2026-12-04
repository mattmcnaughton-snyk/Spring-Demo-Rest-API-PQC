package com.example.demo.controller;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Builds the JSON responses for the crypto demo endpoints. Only public values are returned:
 * shared secrets are compared and reported by length, never echoed.
 */
final class CryptoResponses {

    private CryptoResponses() {
    }

    static Map<String, Object> signature(String algorithm, byte[] publicKey, byte[] signature,
            boolean verified) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("algorithm", algorithm);
        response.put("publicKeyBytes", publicKey.length);
        response.put("signatureBytes", signature.length);
        response.put("signature", Base64.getEncoder().encodeToString(signature));
        response.put("verified", verified);
        return response;
    }

    static Map<String, Object> keyExchange(String algorithm, byte[] publicKey, byte[] ciphertext,
            byte[] senderSecret, byte[] receiverSecret) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("algorithm", algorithm);
        response.put("publicKeyBytes", publicKey.length);
        if (ciphertext != null) {
            response.put("ciphertextBytes", ciphertext.length);
        }
        response.put("sharedSecretBytes", senderSecret.length);
        response.put("secretsMatch", MessageDigest.isEqual(senderSecret, receiverSecret));
        return response;
    }
}
