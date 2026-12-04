package com.example.demo.controller;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Map;

import javax.crypto.KeyAgreement;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Step 2 of 3: algorithms the advisory permits in the interim. Snyk Code does not report
 * them, but they are still quantum-vulnerable: Shor's algorithm breaks RSA and elliptic-curve
 * cryptography at any key size. Moving here clears the finding without completing the
 * migration; {@link PostQuantumCryptoController} shows the post-quantum replacement.
 */
@RestController
@RequestMapping("/crypto/interim")
public class InterimCryptoController {

    /** RSA at 3072 bits or more. */
    @GetMapping("/sign/rsa-3072")
    public Map<String, Object> rsa3072(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA384withRSA"), message);
    }

    /** Elliptic curve P-384. */
    @GetMapping("/sign/ec-p384")
    public Map<String, Object> ecP384(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        return sign(generator.generateKeyPair(), Signature.getInstance("SHA384withECDSA"), message);
    }

    /** Elliptic-curve Diffie-Hellman on P-384. */
    @GetMapping("/key-exchange/ecdh-p384")
    public Map<String, Object> ecdhP384() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair alice = generator.generateKeyPair();
        KeyPair bob = generator.generateKeyPair();

        KeyAgreement aliceAgreement = KeyAgreement.getInstance("ECDH");
        aliceAgreement.init(alice.getPrivate());
        aliceAgreement.doPhase(bob.getPublic(), true);

        KeyAgreement bobAgreement = KeyAgreement.getInstance("ECDH");
        bobAgreement.init(bob.getPrivate());
        bobAgreement.doPhase(alice.getPublic(), true);

        return CryptoResponses.keyExchange("ECDH-P384", alice.getPublic().getEncoded(), null,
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
