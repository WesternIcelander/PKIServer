package io.siggi.pkiserver;

import io.siggi.pkiserver.store.CaRole;
import io.siggi.pkiserver.store.SigningCert;
import io.siggi.pkiserver.store.Store;
import io.siggi.pkiserver.store.StoredCrl;
import io.siggi.pkiserver.x509.X509Util;

import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRLEntry;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Validates certificates against the signing certificates installed on the server.
 * <p>
 * The only trust anchors are the installed roots; the JDK trust store is never used. Paths
 * are built only through installed intermediates (whatever else a client sends is ignored),
 * validated with the JDK's PKIX {@link CertPathValidator} (with revocation checking off: the
 * server never fetches anything).
 * <p>
 * A path is validated at the latest {@code notBefore} on it, so the certificate itself may be
 * expired, not yet valid (e.g. a CA renewed ahead of time) or revoked, as long as it was issued
 * properly. For uploads ({@link #validateUpload}), the signing certificates above it must
 * still be valid, so a revoked or expired CA can't get new certificates published.
 */
final class ChainValidator {
    /** Longest chain considered (target + intermediates + root), against loops and blowups. */
    static final int MAX_PATH_LENGTH = 8;

    private final Store store;

    ChainValidator(Store store) {
        this.store = store;
    }

    /** Why a certificate didn't validate. */
    static final class ValidationException extends Exception {
        ValidationException(String message) {
            super(message);
        }
    }

    /**
     * Validates an uploaded certificate at {@code now}: like {@link #validate}, and in addition
     * no signing certificate on the path may have expired by {@code now} or be revoked by its
     * issuer's current CRL on this server. The certificate itself may be expired or revoked.
     *
     * @return the issuing signing certificates, the direct issuer first and the root last
     * @throws ValidationException with a human-readable reason if no such path exists
     */
    List<SigningCert> validateUpload(X509Certificate target, Instant now) throws ValidationException {
        return validate(target, null, now);
    }

    /**
     * Re-verifies a stored certificate, for the startup integrity check.
     * <p>
     * Independent of the current time and of revocation: stored objects stay published when
     * they, or the signing certificates above them, expire or are revoked. Each candidate path
     * is validated with PKIX at the latest {@code notBefore} on it, so target and path must have
     * been valid at a common instant; whatever passed {@link #validateUpload} passes here too.
     *
     * @param issuerSlug if not null, only paths whose direct issuer has this slug count
     * @return the issuing signing certificates, the direct issuer first and the root last
     * @throws ValidationException with a human-readable reason if no such path exists
     */
    List<SigningCert> validate(X509Certificate target, String issuerSlug) throws ValidationException {
        return validate(target, issuerSlug, null);
    }

    /** @param now if not null, the signing certificates on the path must be valid at {@code now} */
    private List<SigningCert> validate(X509Certificate target, String issuerSlug, Instant now)
            throws ValidationException {
        List<SigningCert> roots = new ArrayList<>();
        for (SigningCert sc : store.signingCerts()) {
            if (sc.role() == CaRole.ROOT) roots.add(sc);
        }
        List<List<SigningCert>> candidates = new ArrayList<>();
        findPaths(target, new ArrayList<>(), candidates);
        if (issuerSlug != null) candidates.removeIf(path -> !path.get(0).slug().equals(issuerSlug));
        if (candidates.isEmpty()) {
            throw new ValidationException(roots.isEmpty() ? "no root is installed on this server" : noPathReason(target));
        }
        String firstProblem = null;
        for (List<SigningCert> path : candidates) {
            Instant at = target.getNotBefore().toInstant();
            for (SigningCert sc : path) {
                Instant notBefore = sc.cert().getNotBefore().toInstant();
                if (notBefore.isAfter(at)) at = notBefore;
            }
            String problem = pkixProblem(target, path, roots, at);
            if (problem == null && now != null) problem = issuerProblem(path, now);
            if (problem == null) return List.copyOf(path);
            if (firstProblem == null) firstProblem = problem;
        }
        throw new ValidationException(firstProblem);
    }

    /**
     * Why the signing certificates on {@code path} can't issue at {@code now}: one has expired,
     * or one below the root is revoked by its issuer's current CRL on this server (a CA without
     * a current CRL revokes nothing); null if they all can. Not yet valid is fine.
     */
    private String issuerProblem(List<SigningCert> path, Instant now) {
        for (int i = 0; i < path.size(); i++) {
            SigningCert sc = path.get(i);
            X509Certificate cert = sc.cert();
            if (now.isAfter(cert.getNotAfter().toInstant())) {
                return "the signing certificate \"" + sc.slug() + "\" (" + sc.subject().getName()
                        + ") expired on " + cert.getNotAfter().toInstant();
            }
            if (i + 1 < path.size()) {
                SigningCert issuer = path.get(i + 1);
                StoredCrl crl = store.currentCrl(issuer.slug());
                X509CRLEntry entry = crl == null ? null : crl.crl().getRevokedCertificate(cert);
                if (entry != null) {
                    return "the signing certificate \"" + sc.slug() + "\" (" + sc.subject().getName()
                            + ", serial " + X509Util.formatSerial(cert.getSerialNumber()) + ") is revoked by CRL #"
                            + crl.number() + " of \"" + issuer.slug() + "\" since "
                            + entry.getRevocationDate().toInstant();
                }
            }
        }
        return null;
    }

    /**
     * Depth-first search for every chain of installed signing certificates from the issuer of
     * {@code cert} up to an installed root, following subject DN and signature.
     */
    void findPaths(X509Certificate cert, List<SigningCert> above, List<List<SigningCert>> out) {
        if (above.size() + 1 >= MAX_PATH_LENGTH) return;
        for (SigningCert issuer : store.signingCertsBySubject(cert.getIssuerX500Principal())) {
            if (!signedBy(cert, issuer.cert())) continue;
            boolean loop = false;
            for (SigningCert sc : above) {
                if (sc.sha256().equals(issuer.sha256())) loop = true;
            }
            if (loop) continue;
            above.add(issuer);
            if (issuer.role() == CaRole.ROOT) {
                out.add(new ArrayList<>(above));
            } else {
                findPaths(issuer.cert(), above, out);
            }
            above.remove(above.size() - 1);
        }
    }

    private static boolean signedBy(X509Certificate cert, X509Certificate issuer) {
        try {
            cert.verify(issuer.getPublicKey());
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /** Why no path of installed certificates leads from {@code target} to a root. */
    private String noPathReason(X509Certificate target) {
        String issuerName = target.getIssuerX500Principal().getName();
        List<SigningCert> issuers = store.signingCertsBySubject(target.getIssuerX500Principal());
        if (issuers.isEmpty()) {
            return "issuer " + issuerName + " is not installed on this server";
        }
        for (SigningCert issuer : issuers) {
            if (signedBy(target, issuer.cert())) {
                return "issuer " + issuerName + " (\"" + issuer.slug() + "\") does not chain to an installed root";
            }
        }
        return "signature does not verify with the key of any installed certificate named " + issuerName;
    }

    /** Runs PKIX validation of {@code target} through {@code path}; null if it passes. */
    private static String pkixProblem(X509Certificate target, List<SigningCert> path, List<SigningCert> roots,
                                      Instant at) {
        List<X509Certificate> certs = new ArrayList<>();
        certs.add(target);
        for (int i = 0; i < path.size() - 1; i++) certs.add(path.get(i).cert()); // root is the anchor
        Set<TrustAnchor> anchors = new HashSet<>();
        for (SigningCert root : roots) anchors.add(new TrustAnchor(root.cert(), null));
        try {
            CertPath certPath = CertificateFactory.getInstance("X.509").generateCertPath(certs);
            PKIXParameters params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false); // checked against our own CRLs instead
            params.setDate(Date.from(at));
            CertPathValidator.getInstance("PKIX").validate(certPath, params);
            return null;
        } catch (CertPathValidatorException e) {
            int index = e.getIndex();
            String where = index >= 0 && index < certs.size()
                    ? " at " + certs.get(index).getSubjectX500Principal().getName() : "";
            String cause = e.getCause() != null && e.getCause().getMessage() != null
                    && !e.getCause().getMessage().equals(e.getMessage()) ? ": " + e.getCause().getMessage() : "";
            return "certificate path validation failed" + where + ": " + e.getMessage() + cause;
        } catch (CertificateException | InvalidAlgorithmParameterException | NoSuchAlgorithmException e) {
            return "certificate path validation failed: " + e.getMessage();
        }
    }
}
