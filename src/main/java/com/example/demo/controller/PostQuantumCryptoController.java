package com.example.demo.controller;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Map;

import javax.crypto.KEM;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Step 3 of 3: the post-quantum migration. These use the NIST post-quantum standards that
 * are built into the JDK from Java 24, at the parameter sets the NSA's CNSA 2.0 suite
 * specifies:
 *
 * - ML-DSA-87 (FIPS 204) replaces RSA, ECDSA, DSA and EdDSA for signatures.
 * - ML-KEM-1024 (FIPS 203) replaces Diffie-Hellman and ECDH for key establishment.
 */
@RestController
@RequestMapping("/crypto/pqc")
public class PostQuantumCryptoController {

    /** ML-DSA-87 signature. */
    @GetMapping("/sign/ml-dsa-87")
    public Map<String, Object> mlDsa87(@RequestParam(defaultValue = "hello") String message)
            throws GeneralSecurityException {
        KeyPair keyPair = KeyPairGenerator.getInstance("ML-DSA-87").generateKeyPair();
        byte[] data = message.getBytes(StandardCharsets.UTF_8);

        Signature signer = Signature.getInstance("ML-DSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(data);
        byte[] signature = signer.sign();

        signer.initVerify(keyPair.getPublic());
        signer.update(data);
        return CryptoResponses.signature("ML-DSA-87", keyPair.getPublic().getEncoded(),
                signature, signer.verify(signature));
    }

    /**
     * ML-KEM-1024 key encapsulation. Unlike Diffie-Hellman, a KEM has the sender encapsulate
     * a fresh secret against the receiver's public key; the receiver decapsulates it with
     * the private key.
     */
    @GetMapping("/key-exchange/ml-kem-1024")
    public Map<String, Object> mlKem1024() throws GeneralSecurityException {
        KeyPair receiver = KeyPairGenerator.getInstance("ML-KEM-1024").generateKeyPair();
        KEM kem = KEM.getInstance("ML-KEM");

        KEM.Encapsulated sent = kem.newEncapsulator(receiver.getPublic()).encapsulate();
        byte[] received = kem.newDecapsulator(receiver.getPrivate())
                .decapsulate(sent.encapsulation())
                .getEncoded();

        return CryptoResponses.keyExchange("ML-KEM-1024", receiver.getPublic().getEncoded(),
                sent.encapsulation(), sent.key().getEncoded(), received);
    }
}
