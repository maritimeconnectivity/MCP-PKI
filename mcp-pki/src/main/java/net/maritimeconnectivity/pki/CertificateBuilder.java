/*
 * Copyright 2017 Danish Maritime Authority.
 * Copyright 2020 Maritime Connectivity Platform Consortium
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package net.maritimeconnectivity.pki;

import lombok.NonNull;
import lombok.extern.slf4j.Slf4j;
import net.maritimeconnectivity.pki.exception.PKIRuntimeException;
import net.maritimeconnectivity.pki.pkcs11.P11PKIConfiguration;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.OtherName;
import org.bouncycastle.asn1.x509.X509ObjectIdentifiers;
import org.bouncycastle.cert.CertIOException;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.X509KeyUsage;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.BigIntegers;

import java.math.BigInteger;
import java.security.AuthProvider;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Date;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

/**
 * Class that contains functions for generating client certificates
 */
@Slf4j
public class CertificateBuilder {

    private final KeystoreHandler keystoreHandler;
    private final SecureRandom random;

    private static final Set<Character> RESERVED_CHARACTERS = new HashSet<>(Arrays.asList(',', '+', '"', '\\', '<', '>', ';', '=', '/'));

    public CertificateBuilder(@NonNull KeystoreHandler keystoreHandler) {
        this.keystoreHandler = keystoreHandler;
        this.random = new SecureRandom();
    }

    /**
     * Builds and signs a certificate. The certificate will be build on the given subject-public-key and signed with
     * the given issuer-private-key. The issuer and subject will be identified in the strings provided.
     *
     * @param serialNumber        The serial number of the new certificate.
     * @param signerPrivateKey    Private key for signing the certificate
     * @param signerPublicKey     Public key of the signing certificate
     * @param subjectPublicKey    Public key for the new certificate
     * @param issuer              DN of the signing certificate
     * @param subject             DN of the new certificate
     * @param customAttrs         The custom MC attributes to include in the certificate
     * @param type                Type of certificate, can be "ROOTCA", "INTERMEDIATE" or "ENTITY".
     * @param ocspUrl             OCSP endpoint
     * @param crlUrl              CRL endpoint - can be null
     * @param p11AuthProvider     The provider that should be used - can be null
     * @param validityPeriod      How many months the certificate should be valid
     * @param issuerNotValidAfter The Date that the issuer certificate expires
     * @return A signed X509Certificate
     * @throws NoSuchAlgorithmException  if the needed underlying algorithms don't exist in the crypto provider
     * @throws CertIOException           if extensions cannot be added to the certificate
     * @throws OperatorCreationException if the certificate signer cannot be instantiated
     * @throws CertificateException      if the certificate cannot be built
     */
    public X509Certificate buildAndSignCert(BigInteger serialNumber, PrivateKey signerPrivateKey, PublicKey signerPublicKey, PublicKey subjectPublicKey, X500Name issuer, X500Name subject,
                                            Map<String, String> customAttrs, String type, String ocspUrl, String crlUrl, AuthProvider p11AuthProvider, int validityPeriod, Date issuerNotValidAfter) throws NoSuchAlgorithmException, CertIOException, OperatorCreationException, CertificateException {
        // Dates are converted to GMT/UTC inside the cert builder
        Date now = Date.from(Instant.now());
        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"));
        cal.setTime(now);

        if (validityPeriod <= 0) {
            throw new IllegalArgumentException("The validity period length should be a positive integer number.");
        }
        cal.add(Calendar.MONTH, validityPeriod);
        Date expire = cal.getTime();

        // If the computed expiry date is after the expiry date of the issuing certificate
        // we just clamp it to the one of the issuing certificate
        if (issuerNotValidAfter != null && expire.after(issuerNotValidAfter)) {
            expire = issuerNotValidAfter;
        }

        X509v3CertificateBuilder certV3Bldr = new JcaX509v3CertificateBuilder(
                issuer,
                serialNumber,
                now, // Valid from now...
                expire, // until CERT_EXPIRE_YEAR
                subject,
                subjectPublicKey);
        JcaX509ExtensionUtils extensionUtil = new JcaX509ExtensionUtils();
        // Create certificate extensions
        // CA keys are EC keys, so keyEncipherment must not be set (RFC 5480 section 3), and nonRepudiation
        // (contentCommitment) must not be set on CA certificates (CA/B Forum Baseline Requirements 7.1.2)
        if ("ROOTCA".equals(type)) {
            // The root CA only signs certificates and CRLs
            certV3Bldr = certV3Bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .addExtension(Extension.keyUsage, true, new X509KeyUsage(X509KeyUsage.keyCertSign |
                            X509KeyUsage.cRLSign));
        } else if ("INTERMEDIATE".equals(type)) {
            // digitalSignature is needed as intermediate CAs sign OCSP responses directly
            certV3Bldr = certV3Bldr.addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .addExtension(Extension.keyUsage, true, new X509KeyUsage(X509KeyUsage.digitalSignature |
                            X509KeyUsage.keyCertSign |
                            X509KeyUsage.cRLSign));
        } else {
            // Subject Alternative Name
            GeneralName[] genNames = null;
            if (customAttrs != null && !customAttrs.isEmpty()) {
                genNames = new GeneralName[customAttrs.size()];
                Iterator<Map.Entry<String, String>> it = customAttrs.entrySet().iterator();
                int idx = 0;
                while (it.hasNext()) {
                    Map.Entry<String, String> pair = it.next();
                    if (PKIConstants.X509_SAN_DNSNAME.equals(pair.getKey())) {
                        genNames[idx] = new GeneralName(GeneralName.dNSName, pair.getValue());
                    } else {
                        OtherName otherName = new OtherName(new ASN1ObjectIdentifier(pair.getKey()), new DERUTF8String(pair.getValue()));
                        genNames[idx] = new GeneralName(GeneralName.otherName, otherName);
                    }
                    idx++;
                }
            }
            if (genNames != null) {
                certV3Bldr = certV3Bldr.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(genNames));
            }
        }
        // Basic extension setup
        certV3Bldr = certV3Bldr.addExtension(Extension.authorityKeyIdentifier, false, extensionUtil.createAuthorityKeyIdentifier(signerPublicKey))
                .addExtension(Extension.subjectKeyIdentifier, false, extensionUtil.createSubjectKeyIdentifier(subjectPublicKey));
        // CRL Distribution Points
        DistributionPointName distPointOne = new DistributionPointName(new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, crlUrl)));
        DistributionPoint[] distPoints = new DistributionPoint[1];
        distPoints[0] = new DistributionPoint(distPointOne, null, null);
        certV3Bldr.addExtension(Extension.cRLDistributionPoints, false, new CRLDistPoint(distPoints));
        // OCSP endpoint - is not available for the CAs
        if (ocspUrl != null) {
            GeneralName ocspName = new GeneralName(GeneralName.uniformResourceIdentifier, ocspUrl);
            AuthorityInformationAccess authorityInformationAccess = new AuthorityInformationAccess(X509ObjectIdentifiers.ocspAccessMethod, ocspName);
            certV3Bldr.addExtension(Extension.authorityInfoAccess, false, authorityInformationAccess);
        }
        // Create the key signer
        JcaContentSignerBuilder builder = new JcaContentSignerBuilder(PKIConstants.SIGNER_ALGORITHM);
        if (p11AuthProvider != null) {
            builder.setProvider(p11AuthProvider);
        } else {
            builder.setProvider(PKIConstants.BC_PROVIDER_NAME);
        }
        ContentSigner signer = builder.build(signerPrivateKey);
        return new JcaX509CertificateConverter().setProvider(PKIConstants.BC_PROVIDER_NAME).getCertificate(certV3Bldr.build(signer));
    }

    /**
     * Generates a signed certificate for an entity.
     *
     * @param serialNumber    The serial number of the certificate
     * @param country         The country of org/entity
     * @param orgName         The name of the organization the entity belongs to
     * @param type            The type of the  entity
     * @param callName        The name of the entity
     * @param email           The email of the entity
     * @param uid             The UID of the certificate
     * @param validityPeriod  How many months the certificate should be valid
     * @param publicKey       The public key of the entity
     * @param customAttr      Custom attributes that should be added to the certificate
     * @param signingAlias    The alias of the CA that should be used to sign the certificate
     * @param baseCrlOcspURI  The base URI used for the CRL and OCSP endpoint. This will be prepended: (ocsp|crl)/urn:mrn:mcl:ca:...
     * @param p11AuthProvider The provider that should be used - can be null
     * @return Returns a signed X509Certificate
     * @throws CertificateException      if the certificate cannot be built
     * @throws OperatorCreationException if the certificate cannot be built
     * @throws CertIOException           if the certificate cannot be built
     * @throws NoSuchAlgorithmException  if the certificate cannot be built
     */
    public X509Certificate generateCertForEntity(BigInteger serialNumber, String country, String orgName, String type,
                                                 String callName, String email, String uid, int validityPeriod, PublicKey publicKey,
                                                 Map<String, String> customAttr, String signingAlias, String baseCrlOcspURI,
                                                 AuthProvider p11AuthProvider) throws CertificateException, OperatorCreationException, CertIOException, NoSuchAlgorithmException {
        KeyStore.PrivateKeyEntry signingCertEntry = keystoreHandler.getSigningCertEntry(signingAlias);
        Certificate signingCert = signingCertEntry.getCertificate();
        X509Certificate signingX509Cert = (X509Certificate) signingCert;

        // Try to find the correct country code, else we just use the unknown country code
        String orgCountryCode = "XX";

        // If the country is already 2 characters, we check if it is a valid country code
        if (country != null && country.trim().length() == 2) {
            String tmp = country.trim();
            if (!Locale.of("", tmp).getDisplayCountry(Locale.ENGLISH).isEmpty()) {
                orgCountryCode = tmp;
            }
        } else if (CountryMapper.ISO_TITLE_OVERRIDES.containsKey(country)) {
            orgCountryCode = CountryMapper.ISO_TITLE_OVERRIDES.get(country);
        } else {
            String[] locales = Locale.getISOCountries();
            for (String countryCode : locales) {
                Locale loc = Locale.of("", countryCode);
                if (loc.getDisplayCountry(Locale.ENGLISH).equalsIgnoreCase(country)) {
                    orgCountryCode = loc.getCountry();
                    break;
                }
            }
        }

        String subjectDn = "C=" + escapeSpecialCharacters(orgCountryCode) + ", " +
                "O=" + escapeSpecialCharacters(orgName) + ", " +
                "OU=" + escapeSpecialCharacters(type) + ", " +
                "CN=" + escapeSpecialCharacters(callName) + ", " +
                "UID=" + escapeSpecialCharacters(uid);
        if (email != null && !email.isEmpty()) {
            subjectDn += ", E=" + escapeSpecialCharacters(email);
        }
        String ocspUrl = baseCrlOcspURI + "ocsp/" + signingAlias;
        String crlUrl = baseCrlOcspURI + "crl/" + signingAlias;
        return buildAndSignCert(serialNumber, signingCertEntry.getPrivateKey(), signingX509Cert.getPublicKey(),
                publicKey, new JcaX509CertificateHolder(signingX509Cert).getSubject(), new X500Name(subjectDn),
                customAttr, "ENTITY", ocspUrl, crlUrl, p11AuthProvider, validityPeriod, signingX509Cert.getNotAfter());
    }

    /**
     * Generates a keypair (public and private) based on Elliptic curves.
     *
     * @param pkiConfiguration a configuration for the PKI
     * @return The generated keypair
     */
    public static KeyPair generateKeyPair(PKIConfiguration pkiConfiguration) {
        ECGenParameterSpec ecGenSpec = new ECGenParameterSpec(PKIConstants.ELLIPTIC_CURVE);
        KeyPairGenerator g;
        try {
            g = KeyPairGenerator.getInstance("ECDSA", PKIConstants.BC_PROVIDER_NAME);
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new PKIRuntimeException(e.getMessage(), e);
        }
        try {
            SecureRandom secureRandom;
            if (pkiConfiguration instanceof P11PKIConfiguration p11PKIConfiguration) {
                secureRandom = SecureRandom.getInstance(PKIConstants.PKCS11, p11PKIConfiguration.getProvider());
            } else {
                secureRandom = new SecureRandom();
            }
            g.initialize(ecGenSpec, secureRandom);
        } catch (InvalidAlgorithmParameterException | NoSuchAlgorithmException e) {
            throw new PKIRuntimeException(e.getMessage(), e);
        }
        return g.generateKeyPair();
    }

    /**
     * Generates a keypair (public and private) based on Elliptic curves on an HSM using PKCS#11
     *
     * @param p11PKIConfiguration a PKCS#11 configuration for the PKI
     * @return The generated keypair
     */
    public static KeyPair generateKeyPairPKCS11(P11PKIConfiguration p11PKIConfiguration) {
        ECGenParameterSpec ecGenSpec = new ECGenParameterSpec(PKIConstants.ELLIPTIC_CURVE);
        KeyPairGenerator g;
        try {
            g = KeyPairGenerator.getInstance("EC", p11PKIConfiguration.getProvider());
            g.initialize(ecGenSpec, SecureRandom.getInstance(PKIConstants.PKCS11, p11PKIConfiguration.getProvider()));
        } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException e) {
            throw new PKIRuntimeException(e.getMessage(), e);
        }
        return g.generateKeyPair();
    }

    /**
     * Generate a unique serial number to uniquely identify certificates.
     *
     * @param pkiConfiguration a configuration for the PKI
     * @return a unique serialnumber
     */
    public BigInteger generateSerialNumber(PKIConfiguration pkiConfiguration) {
        // BigInteger => NUMERICAL(50) MySQL
        // Max number supported in X509 serial number 2^159-1 = 730750818665451459101842416358141509827966271487
        BigInteger maxValue = new BigInteger("730750818665451459101842416358141509827966271487");
        BigInteger minValue = BigInteger.ONE;
        if (pkiConfiguration instanceof P11PKIConfiguration p11PKIConfiguration) {
            return BigIntegers.createRandomInRange(minValue, maxValue, getSerialNumberRandom(p11PKIConfiguration.getProvider()));
        }
        return BigIntegers.createRandomInRange(minValue, maxValue, random);
    }

    /**
     * Returns the SecureRandom of the given PKCS#11 provider, or the default one if the provider offers none.
     * SunPKCS11 registers no SecureRandom for tokens that support 32 sessions or fewer, e.g. a YubiKey.
     *
     * @param provider a PKCS#11 provider
     * @return the SecureRandom to use for generating serial numbers
     */
    SecureRandom getSerialNumberRandom(Provider provider) {
        try {
            return SecureRandom.getInstance(PKIConstants.PKCS11, provider);
        } catch (NoSuchAlgorithmException e) {
            log.warn("PKCS#11 provider {} offers no SecureRandom, using the default one for the serial number", provider.getName());
            return random;
        }
    }

    /**
     * Escapes characters that are reserved for DN attributes according to
     * <a href="https://datatracker.ietf.org/doc/html/rfc4514">RFC 4514</a> and
     * <a href="https://docs.microsoft.com/en-us/previous-versions/windows/desktop/ldap/distinguished-names">Distinguished Names (Microsoft)</a>.
     *
     * @param string The string that is going to be escaped
     * @return A string where reserved characters have been escaped
     */
    public static String escapeSpecialCharacters(String string) {
        StringBuilder stringBuilder = new StringBuilder();
        for (char c : string.toCharArray()) {
            String escaped;
            if (RESERVED_CHARACTERS.contains(c)) {
                escaped = "\\" + c;
            } else if (c == '\u0000') {
                escaped = "\\00";
            } else if (c == '\f') {
                escaped = "\\0A";
            } else if (c == '\r') {
                escaped = "\\0D";
            } else {
                escaped = String.valueOf(c);
            }
            stringBuilder.append(escaped);
        }
        String escapedString = stringBuilder.toString();
        if (escapedString.startsWith("#") || escapedString.startsWith(" ")) {
            escapedString = "\\" + escapedString;
        }
        if (escapedString.endsWith(" ")) {
            String tmp = escapedString.substring(0, escapedString.length() - 1);
            escapedString = tmp + "\\ ";
        }
        return escapedString;
    }
}
