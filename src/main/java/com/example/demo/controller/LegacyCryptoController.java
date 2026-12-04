package com.example.demo.controller;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.KeyAgreement;
import javax.crypto.interfaces.DHPublicKey;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Step 1 of 3: algorithms the NSA's December 2026 post-quantum advisory lists as migration
 * targets. Snyk Code reports every one of them as a low severity "Use of non-post-quantum
 * cryptography" finding.
 *
 * See {@link InterimCryptoController} and {@link PostQuantumCryptoController} for the same
 * operations with interim and post-quantum algorithms.
 */
@RestController
@RequestMapping("/crypto/legacy")
public class LegacyCryptoController {

    /** RSA below 3072 bits. */
    @GetMapping("/sign/rsa-2048")
    public Map<String, Object> rsa2048(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA256withRSA"), message);
    }

    /** Elliptic curve other than P-384 / P-521. */
    @GetMapping("/sign/ec-p256")
    public Map<String, Object> ecP256(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA256withECDSA"), message);
    }

    /** DSA. */
    @GetMapping("/sign/dsa")
    public Map<String, Object> dsa(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DSA");
        generator.initialize(2048);
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA256withDSA"), message);
    }

    /** EdDSA. */
    @GetMapping("/sign/ed25519")
    public Map<String, Object> ed25519(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        return sign(generator.generateKeyPair(), Signature.getInstance("Ed25519"), message);
    }

    /** Diffie-Hellman below 3072 bits. */
    @GetMapping("/key-exchange/dh-2048")
    public Map<String, Object> dh2048() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH");
        generator.initialize(2048);
        KeyPair alice = generator.generateKeyPair();

        KeyPairGenerator peerGenerator = KeyPairGenerator.getInstance("DH");
        peerGenerator.initialize(((DHPublicKey) alice.getPublic()).getParams());
        KeyPair bob = peerGenerator.generateKeyPair();

        KeyAgreement aliceAgreement = KeyAgreement.getInstance("DH");
        aliceAgreement.init(alice.getPrivate());
        aliceAgreement.doPhase(bob.getPublic(), true);

        KeyAgreement bobAgreement = KeyAgreement.getInstance("DH");
        bobAgreement.init(bob.getPrivate());
        bobAgreement.doPhase(alice.getPublic(), true);

        return CryptoResponses.keyExchange("DH-2048", alice.getPublic().getEncoded(), null,
                aliceAgreement.generateSecret(), bobAgreement.generateSecret());
    }

    private static Map<String, Object> sign(KeyPair keyPair, Signature signer, String message)
            throws GeneralSecurityException {
        byte[] data = message.getBytes(StandardCharsets.UTF_8);
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        byte[] signature = signer.sign();

        signer.initVerify(keyPair.getPublic());
        signer.update(data);
        return CryptoResponses.signature(signer.getAlgorithm(), keyPair.getPublic().getEncoded(),
                signature, signer.verify(signature));
    }
}
