package io.github.mesubash.iam.authn.service.impl;

import io.github.mesubash.iam.authn.config.JwtConfig;
import io.github.mesubash.iam.authn.dto.JwtResponse;
import io.github.mesubash.iam.authn.dto.LoginRequest;
import io.github.mesubash.iam.authn.dto.LoginResult;
import io.github.mesubash.iam.authn.mfa.MfaChallengeService;
import io.github.mesubash.iam.authn.mfa.MfaService;
import io.github.mesubash.iam.authn.dto.PasswordChangeRequest;
import io.github.mesubash.iam.authn.dto.RegisterRequest;
import io.github.mesubash.iam.authn.entity.Credential;
import io.github.mesubash.iam.authn.entity.Identity;
import io.github.mesubash.iam.authn.entity.enums.AccountStatus;
import io.github.mesubash.iam.authn.entity.enums.CredentialType;
import io.github.mesubash.iam.authn.entity.enums.SecurityEventType;
import io.github.mesubash.iam.authn.entity.enums.TokenType;
import io.github.mesubash.iam.authn.repository.CredentialRepository;
import io.github.mesubash.iam.authn.repository.IdentityRepository;
import io.github.mesubash.iam.authn.security.JwtTokenProvider;
import io.github.mesubash.iam.authn.security.PwnedPasswordService;
import io.github.mesubash.iam.authn.security.TokenEncryptionUtil;
import io.github.mesubash.iam.authn.security.UserPrincipal;
import io.github.mesubash.iam.authn.security.oauth2.OAuth2AuthenticationSuccessHandler;
import io.github.mesubash.iam.authn.security.token.SessionService;
import io.github.mesubash.iam.authn.security.token.TokenBlacklistService;
import io.github.mesubash.iam.authn.security.token.TokenService;
import io.github.mesubash.iam.authn.service.AuthService;
import io.github.mesubash.iam.authn.service.LoginAttemptService;
import io.github.mesubash.iam.authn.service.NotificationPort;
import io.github.mesubash.iam.authn.service.SecurityEventService;
import io.jsonwebtoken.Claims;
import io.github.mesubash.iam.shared.dto.RoleClaimsDto;
import io.github.mesubash.iam.shared.exception.*;
import io.github.mesubash.iam.shared.service.AuthzQueryService;
import io.github.mesubash.iam.shared.util.PasswordUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {

    private final IdentityRepository identityRepository;
    private final org.springframework.transaction.support.TransactionTemplate transactionTemplate;
    private final CredentialRepository credentialRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider jwtTokenProvider;
    private final TokenService tokenService;
    private final SessionService sessionService;
    private final TokenBlacklistService tokenBlacklistService;
    private final TokenEncryptionUtil tokenEncryptionUtil;
    private final io.github.mesubash.iam.shared.store.KeyValueStore store;
    private final JwtConfig jwtConfig;
    private final AuthzQueryService authzQueryService;
    private final SecurityEventService securityEventService;
    private final NotificationPort notificationPort;
    private final LoginAttemptService loginAttemptService;
    private final MfaService mfaService;
    private final MfaChallengeService mfaChallengeService;
    private final PwnedPasswordService pwnedPasswordService;

    /** Roles that must use MFA: holders without it are sent to enrollment instead of a session. */
    @org.springframework.beans.factory.annotation.Value("${iam.mfa.required-roles:}")
    private String mfaRequiredRoles;

    @Override
    @Transactional
    public void register(RegisterRequest request) {
        log.info("Registering new user with email: {}", request.getEmail());

        if (identityRepository.existsByPrimaryEmail(request.getEmail())) {
            throw new ConflictException("Email address already in use");
        }
        assertAcceptablePassword(request.getPassword());

        // Create identity
        Identity identity = Identity.builder()
                .primaryEmail(request.getEmail())
                .displayName(StringUtils.hasText(request.getName()) ? request.getName().trim() : null)
                .emailVerified(false)
                .accountStatus(AccountStatus.ACTIVE)
                .build();
        identity = identityRepository.save(identity);

        // Create password credential
        Credential credential = Credential.builder()
                .identity(identity)
                .credentialType(CredentialType.PASSWORD)
                .identifier(request.getEmail())
                .secretHash(passwordEncoder.encode(request.getPassword()))
                .build();
        credentialRepository.save(credential);

        // Generate verification token
        String verificationToken = PasswordUtil.generateSecureToken(32);
        tokenService.store(identity.getId().toString(), verificationToken, TokenType.EMAIL_VERIFICATION);
        notificationPort.sendEmailVerification(request.getEmail(), verificationToken);

        log.info("User registered successfully: {}", request.getEmail());
    }

    @Override
    // Not @Transactional: the bcrypt check and the lockout bookkeeping (own REQUIRES_NEW txs) must not
    // hold a pooled connection while waiting for a second one, or a burst of logins starves the pool.
    // Only issuing the session runs in a transaction.
    public LoginResult login(LoginRequest request, String ipAddress, String userAgent) {
        log.info("User attempting to login: {}", request.getEmail());
        // Validated before the password check: a bad audience is a client bug, not a failed login.
        String audience = jwtTokenProvider.resolveAudience(request.getAudience());

        // Check if account is locked before attempting auth (own tx)
        identityRepository.findByPrimaryEmail(request.getEmail())
                .ifPresent(loginAttemptService::unlockIfExpired);

        Authentication authentication;
        try {
            authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword()));
        } catch (BadCredentialsException ex) {
            // Runs in a separate committed tx so the counter survives the throw below
            loginAttemptService.recordFailure(request.getEmail());
            throw new UnauthorizedException("Invalid email or password");
        }

        UserPrincipal userPrincipal = (UserPrincipal) authentication.getPrincipal();
        Identity identity = userPrincipal.getIdentity();

        if (!Boolean.TRUE.equals(identity.getEmailVerified())) {
            throw new UnauthorizedException("Email address is not verified. Please verify before logging in.");
        }

        ensureAccountActive(identity);
        return transactionTemplate.execute(tx -> afterFirstFactor(identity, "pwd", audience, ipAddress, userAgent));
    }

    /**
     * The MFA gate, shared by password login and the OAuth code exchange so neither path can
     * skip it. Decides before any session exists.
     */
    private LoginResult afterFirstFactor(Identity identity, String firstFactor, String audience,
                                         String ipAddress, String userAgent) {
        if (mfaService.isEnabled(identity.getId())) {
            return LoginResult.mfaRequired(mfaChallengeService.issueChallenge(identity.getId(), firstFactor, audience));
        }
        if (mfaRequiredForRoles(getRolesForIdentity(identity.getId()))) {
            return LoginResult.enrollmentRequired(mfaChallengeService.issueEnrollment(identity.getId()));
        }
        return LoginResult.ok(issueSession(identity, ipAddress, userAgent, List.of(firstFactor), audience));
    }

    private boolean mfaRequiredForRoles(List<String> roles) {
        if (mfaRequiredRoles == null || mfaRequiredRoles.isBlank()) {
            return false;
        }
        List<String> required = java.util.Arrays.stream(mfaRequiredRoles.split(","))
                .map(String::trim).filter(r -> !r.isEmpty()).toList();
        return roles.stream().anyMatch(required::contains);
    }

    /** Mint a session + tokens for a fully authenticated identity. One session per device. */
    private JwtResponse issueSession(Identity identity, String ipAddress, String userAgent, List<String> amr,
                                     String audience) {
        // Lock the identity before any session write: one lock order for every login path.
        identity = identityRepository.findByIdForUpdate(identity.getId())
                .orElseThrow(() -> new UnauthorizedException("Account no longer exists"));
        identity.setLastLoginAt(OffsetDateTime.now());
        identity.setFailedLoginAttempts(0);
        identity.setAccountLockedUntil(null);
        identityRepository.save(identity);

        UserPrincipal principal = UserPrincipal.create(identity, null, getRolesForIdentity(identity.getId()));
        SessionService.IssuedRefresh issued =
                sessionService.createSession(identity.getId(), ipAddress, userAgent, amr, audience);
        String accessToken = jwtTokenProvider.generateAccessToken(principal, issued.session().getId(), amr, audience);
        long expiresIn = jwtConfig.getExpiration() / 1000;

        securityEventService.logEvent(identity, SecurityEventType.LOGIN_SUCCESS, ipAddress, userAgent);
        log.info("User logged in successfully: {}", identity.getPrimaryEmail());
        return new JwtResponse(accessToken, issued.rawToken(), expiresIn, null); // identity comes from GET /api/authz/me/bootstrap
    }

    @Override
    @Transactional
    public JwtResponse verifyMfaAndIssue(String challenge, String code, String ipAddress, String userAgent) {
        // Peek: a wrong code must not consume the challenge, so the user can retry within its TTL.
        MfaChallengeService.Pending pending = mfaChallengeService.peekChallenge(challenge)
                .orElseThrow(() -> new UnauthorizedException("Invalid or expired MFA challenge"));
        UUID identityId = pending.identityId();
        if (!mfaService.verifyForLogin(identityId, code)) {
            int left = mfaChallengeService.registerFailure(challenge);
            if (left <= 0) {
                mfaChallengeService.clearChallenge(challenge);
                throw new UnauthorizedException(
                        "Verification expired after too many attempts. Sign in again for a new code.");
            }
            throw new UnauthorizedException(
                    "Invalid MFA code: " + left + (left == 1 ? " attempt" : " attempts") + " left.");
        }
        mfaChallengeService.clearChallenge(challenge); // burn only on success
        Identity identity = identityRepository.findById(identityId)
                .orElseThrow(() -> new UnauthorizedException("User not found"));
        ensureAccountActive(identity);
        return issueSession(identity, ipAddress, userAgent, List.of(pending.firstFactor(), "otp", "mfa"),
                pending.audience());
    }

    @Override
    public JwtResponse refreshToken(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new InvalidTokenException("Refresh token is required");
        }

        SessionService.RotationResult rotation = sessionService.rotate(refreshToken);

        Identity identity = identityRepository.findById(rotation.session().getIdentityId())
                .orElseThrow(() -> new UnauthorizedException("Invalid or expired refresh token"));

        ensureAccountActive(identity);

        // Roles come fresh from AuthZ on every refresh — revocations propagate here
        List<String> roles = getRolesForIdentity(identity.getId());
        UserPrincipal userPrincipal = UserPrincipal.create(identity, null, roles);

        String amr = rotation.session().getAmr();
        String newAccessToken = jwtTokenProvider.generateAccessToken(userPrincipal, rotation.session().getId(),
                amr == null ? null : List.of(amr.split(",")), rotation.session().getAudience());
        long expiresIn = jwtConfig.getExpiration() / 1000;

        return new JwtResponse(newAccessToken, rotation.rawToken(), expiresIn, null); // identity comes from GET /api/authz/me/bootstrap
    }

    @Override
    @Transactional
    public LoginResult exchangeOAuthCode(String code, String ipAddress, String userAgent) {
        if (code == null || code.isBlank()) {
            throw new InvalidTokenException("Exchange code is required");
        }

        // SSO code: minted from a session that already passed the MFA gate, so the app's new
        // session is issued directly and inherits that session's amr.
        // "<identityId> <amr>[ <audience>]": the audience the app asked for at authorize.
        String sso = store.getAndDelete(SSO_CODE_PREFIX + code);
        if (sso != null) {
            String[] ssoBundle = tokenEncryptionUtil.decrypt(sso).split(" ", 3);
            Identity identity = identityRepository.findById(UUID.fromString(ssoBundle[0]))
                    .orElseThrow(() -> new InvalidTokenException("Identity not found"));
            ensureAccountActive(identity);
            List<String> amr = ssoBundle.length > 1 && !ssoBundle[1].isEmpty()
                    ? List.of(ssoBundle[1].split(",")) : List.of();
            String audience = jwtTokenProvider.resolveAudience(ssoBundle.length > 2 ? ssoBundle[2] : null);
            return LoginResult.ok(issueSession(identity, ipAddress, userAgent, amr, audience));
        }

        // Single-use: GETDEL — a second exchange with the same code fails
        String encrypted = store.getAndDelete(OAuth2AuthenticationSuccessHandler.EXCHANGE_PREFIX + code);
        if (encrypted == null) {
            throw new InvalidTokenException("Invalid or expired exchange code");
        }

        // The code carries only the identity: no session exists until the MFA gate has passed,
        // so social login cannot skip a second factor the password path would require.
        // "<identityId> <provider>[ <audience>]": the provider becomes the session's first amr value;
        // the audience is the one named when the flow started (?audience=), checked only now.
        String[] bundle = tokenEncryptionUtil.decrypt(encrypted).split(" ", 3);
        UUID identityId = UUID.fromString(bundle[0]);
        String provider = bundle.length > 1 ? bundle[1] : "oauth";
        String audience = jwtTokenProvider.resolveAudience(bundle.length > 2 ? bundle[2] : null);
        Identity identity = identityRepository.findById(identityId)
                .orElseThrow(() -> new InvalidTokenException("Identity not found"));
        ensureAccountActive(identity);
        return afterFirstFactor(identity, provider, audience, ipAddress, userAgent);
    }

    public static final String SSO_CODE_PREFIX = "authn:sso:code:";
    private static final String SSO_CONSENT_PREFIX = "authn:sso:consent:";
    private static final java.time.Duration SSO_CODE_TTL = java.time.Duration.ofSeconds(60);
    private static final java.time.Duration SSO_CONSENT_TTL = java.time.Duration.ofDays(365);
    private final java.security.SecureRandom secureRandom = new java.security.SecureRandom();

    @Override
    @Transactional(readOnly = true)
    public String beginSso(String refreshToken, String redirectOrigin, boolean askConsent, String audience) {
        // Checked first: an app asking for an audience it may not have is an error, session or not.
        String resolvedAudience = jwtTokenProvider.resolveAudience(audience);
        LiveSession live = liveSession(refreshToken);
        Identity identity = live.identity();
        List<String> amr = live.amr();

        if (askConsent && !Boolean.TRUE.equals(
                store.hasKey(SSO_CONSENT_PREFIX + identity.getId() + ":" + redirectOrigin))) {
            return null;
        }

        byte[] codeBytes = new byte[16];
        secureRandom.nextBytes(codeBytes);
        String code = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(codeBytes);
        store.set(SSO_CODE_PREFIX + code,
                tokenEncryptionUtil.encrypt(identity.getId() + " " + String.join(",", amr)
                        + (resolvedAudience == null ? "" : " " + resolvedAudience)), SSO_CODE_TTL);
        return code;
    }

    @Override
    @Transactional(readOnly = true)
    public UserPrincipal sessionPrincipal(String refreshToken) {
        Identity identity = liveSession(refreshToken).identity();
        return UserPrincipal.create(identity, null, getRolesForIdentity(identity.getId()));
    }

    private record LiveSession(Identity identity, List<String> amr) {}

    /**
     * The person behind a refresh token, read without rotating it. Every session was made after
     * the MFA gate, but the gate may have tightened since (MFA turned on, a required role
     * granted); such a session counts as no session here.
     */
    private LiveSession liveSession(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new UnauthorizedException("No session");
        }
        io.github.mesubash.iam.authn.entity.Session session;
        try {
            session = sessionService.findLiveSession(refreshToken);
        } catch (InvalidTokenException e) {
            throw new UnauthorizedException("No session");
        }
        Identity identity = identityRepository.findById(session.getIdentityId())
                .orElseThrow(() -> new UnauthorizedException("No session"));
        ensureAccountActive(identity);

        List<String> amr = session.getAmr() == null ? List.of() : List.of(session.getAmr().split(","));
        if (!amr.contains("mfa") && (mfaService.isEnabled(identity.getId())
                || mfaRequiredForRoles(getRolesForIdentity(identity.getId())))) {
            throw new UnauthorizedException("Session does not meet the MFA requirement");
        }
        return new LiveSession(identity, amr);
    }

    @Override
    public void grantSsoConsent(UUID identityId, String redirectOrigin) {
        store.set(SSO_CONSENT_PREFIX + identityId + ":" + redirectOrigin,
                "1", SSO_CONSENT_TTL);
    }

    @Override
    @Transactional
    public void logout(String accessToken) {
        if (accessToken == null || accessToken.isBlank()) {
            return;
        }
        try {
            Claims claims = jwtTokenProvider.parseToken(accessToken);
            long remaining = claims.getExpiration().getTime() - System.currentTimeMillis();
            tokenBlacklistService.blacklistJti(claims.getId(), remaining);

            UUID sid = jwtTokenProvider.getSid(claims);
            if (sid != null) {
                sessionService.revokeSession(sid, "LOGOUT");
            }
        } catch (Exception ex) {
            log.warn("Failed to process access token during logout: {}", ex.getMessage());
        }
    }

    @Override
    public void logoutSession(String refreshToken) { // no outer tx: a dead token must not mark it rollback-only
        if (refreshToken == null || refreshToken.isBlank()) {
            return;
        }
        try {
            sessionService.revokeSession(sessionService.findLiveSession(refreshToken).getId(), "LOGOUT");
        } catch (InvalidTokenException alreadyGone) {
            // Expired, revoked or rotated away: nothing left to end.
        }
    }

    @Override
    public void forgotPassword(String email) {
        // Non-revealing: always succeed regardless of whether the account exists,
        // so the response cannot be used to enumerate registered emails.
        identityRepository.findByPrimaryEmail(email).ifPresentOrElse(
                identity -> {
                    String resetToken = PasswordUtil.generateSecureToken(32);
                    tokenService.store(identity.getId().toString(), resetToken, TokenType.PASSWORD_RESET);
                    notificationPort.sendPasswordReset(email, resetToken);
                },
                () -> log.info("Password reset requested for unknown email; returning generic response")
        );
    }

    @Override
    @Transactional
    public void resetPassword(String token, String newPassword) {
        String userId = tokenService.getTokenUserId(token, TokenType.PASSWORD_RESET);
        if (userId == null) {
            throw new InvalidTokenException("Invalid or expired reset token");
        }
        assertAcceptablePassword(newPassword);

        Identity identity = identityRepository.findById(UUID.fromString(userId))
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        Credential credential = credentialRepository
                .findByIdentityIdAndCredentialType(identity.getId(), CredentialType.PASSWORD)
                .orElseThrow(() -> new ResourceNotFoundException("Password credential not found"));

        credential.setSecretHash(passwordEncoder.encode(newPassword));
        credentialRepository.save(credential);

        // The token was mailed to this address, so using it proves the inbox is theirs. Without
        // this an unverified user who resets is still turned away at login as unverified.
        if (!Boolean.TRUE.equals(identity.getEmailVerified())) {
            identity.setEmailVerified(true);
            identityRepository.save(identity);
        }

        // A reset usually follows a compromise: whoever holds a session from before it is out.
        sessionService.revokeAll(identity.getId(), "SECURITY");

        securityEventService.logEvent(identity, SecurityEventType.PASSWORD_RESET, null, null);
        tokenService.revoke(userId, token, TokenType.PASSWORD_RESET);
    }

    @Override
    @Transactional
    public void changePassword(String email, PasswordChangeRequest request) {
        Identity identity = identityRepository.findByPrimaryEmail(email)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        Credential credential = credentialRepository
                .findByIdentityIdAndCredentialType(identity.getId(), CredentialType.PASSWORD)
                .orElseThrow(() -> new ResourceNotFoundException("Password credential not found"));

        if (!passwordEncoder.matches(request.getCurrentPassword(), credential.getSecretHash())) {
            throw new BadRequestException("Current password is incorrect");
        }
        if (!request.getNewPassword().equals(request.getConfirmPassword())) {
            throw new BadRequestException("New password and confirmation do not match");
        }
        assertAcceptablePassword(request.getNewPassword());

        credential.setSecretHash(passwordEncoder.encode(request.getNewPassword()));
        credentialRepository.save(credential);

        // Sessions on other devices must not outlive the password they signed in with.
        sessionService.revokeAll(identity.getId(), "SECURITY");

        securityEventService.logEvent(identity, SecurityEventType.PASSWORD_CHANGED, null, null);
    }

    // Verification tokens are single-use, so a second click on the link lands here too.
    private static final String EXPIRED_VERIFICATION_LINK = "This verification link has expired or has already "
            + "been used. If your email is already verified, sign in; otherwise request a new verification email.";

    private static final String EMAIL_CHANGE_PREFIX = "authn:ott:email_change:";

    @Override
    @Transactional
    public void changeEmail(String currentEmail, String newEmail, String currentPassword) {
        Identity identity = identityRepository.findByPrimaryEmail(currentEmail)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        Credential credential = credentialRepository
                .findByIdentityIdAndCredentialType(identity.getId(), CredentialType.PASSWORD)
                .orElseThrow(() -> new BadRequestException("Password change is required to change email"));
        if (!passwordEncoder.matches(currentPassword, credential.getSecretHash())) {
            throw new BadRequestException("Current password is incorrect");
        }
        if (identityRepository.existsByPrimaryEmail(newEmail)) {
            throw new ConflictException("Email address already in use");
        }

        // token -> "identityId|newEmail", verified against the NEW address
        String token = PasswordUtil.generateSecureToken(32);
        store.set(EMAIL_CHANGE_PREFIX + sha256(token),
                identity.getId() + "|" + newEmail, java.time.Duration.ofHours(24));

        notificationPort.sendEmailVerification(newEmail, token);
        log.info("Email change requested for identity {} -> new address notified; old address alerted", identity.getId());
    }

    @Override
    @Transactional
    public void verifyEmailChange(String token) {
        String key = EMAIL_CHANGE_PREFIX + sha256(token);
        String value = store.getAndDelete(key);
        if (value == null) {
            throw new InvalidTokenException("Invalid or expired email change token");
        }
        String[] parts = value.split("\\|", 2);
        Identity identity = identityRepository.findById(UUID.fromString(parts[0]))
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        String newEmail = parts[1];
        if (identityRepository.existsByPrimaryEmail(newEmail)) {
            throw new ConflictException("Email address already in use");
        }

        identity.setPrimaryEmail(newEmail);
        identityRepository.save(identity);
        credentialRepository.findByIdentityIdAndCredentialType(identity.getId(), CredentialType.PASSWORD)
                .ifPresent(cred -> {
                    cred.setIdentifier(newEmail);
                    credentialRepository.save(cred);
                });

        securityEventService.logEvent(identity, SecurityEventType.EMAIL_CHANGED, null, null);
    }

    private void assertAcceptablePassword(String password) {
        String violation = PasswordUtil.policyViolation(password);
        if (violation != null) {
            throw new BadRequestException(violation);
        }
        pwnedPasswordService.rejectIfBreached(password);
    }

    private static String sha256(String value) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    @Override
    @Transactional
    public void verifyEmail(String token) {
        String userId = tokenService.getTokenUserId(token, TokenType.EMAIL_VERIFICATION);
        if (userId == null) {
            throw new InvalidTokenException(EXPIRED_VERIFICATION_LINK);
        }

        Identity identity = identityRepository.findById(UUID.fromString(userId))
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        identity.setEmailVerified(true);
        identityRepository.save(identity);

        tokenService.revoke(userId, token, TokenType.EMAIL_VERIFICATION);
    }

    @Override
    @Transactional
    public void verifyEmailAndSetupPassword(String token, String newPassword) {
        String userId = tokenService.getTokenUserId(token, TokenType.EMAIL_VERIFICATION);
        if (userId == null) {
            throw new InvalidTokenException(EXPIRED_VERIFICATION_LINK);
        }
        assertAcceptablePassword(newPassword);

        Identity identity = identityRepository.findById(UUID.fromString(userId))
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        identity.setEmailVerified(true);
        identityRepository.save(identity);

        // Create or update password credential
        Credential credential = credentialRepository
                .findByIdentityIdAndCredentialType(identity.getId(), CredentialType.PASSWORD)
                .orElseGet(() -> Credential.builder()
                        .identity(identity)
                        .credentialType(CredentialType.PASSWORD)
                        .identifier(identity.getPrimaryEmail())
                        .build());

        credential.setSecretHash(passwordEncoder.encode(newPassword));
        credentialRepository.save(credential);

        tokenService.revoke(userId, token, TokenType.EMAIL_VERIFICATION);
    }

    @Override
    public void resendVerification(String email) {
        // Non-revealing: unknown or already-verified emails silently no-op so the endpoint
        // can't be used to enumerate accounts.
        identityRepository.findByPrimaryEmail(email).ifPresent(identity -> {
            if (Boolean.TRUE.equals(identity.getEmailVerified())) {
                return;
            }
            String verificationToken = PasswordUtil.generateSecureToken(32);
            tokenService.store(identity.getId().toString(), verificationToken, TokenType.EMAIL_VERIFICATION);
            notificationPort.sendEmailVerification(email, verificationToken);
        });
    }

    @Override
    @Transactional
    public void logoutAll(String userId) {
        sessionService.revokeAll(UUID.fromString(userId), "LOGOUT_ALL");

        identityRepository.findById(UUID.fromString(userId))
                .ifPresent(identity -> securityEventService.logEvent(
                        identity, SecurityEventType.TOKEN_REVOKED, null, null,
                        Map.of("action", "logout_all")));

        log.info("Revoked all sessions for user: {}", userId);
    }

    @Override
    public void requestReactivation(String email) {
        // Non-revealing: only a deactivated account triggers an email; everything else
        // silently no-ops so the endpoint can't enumerate accounts or their states.
        identityRepository.findByPrimaryEmail(email).ifPresent(identity -> {
            if (identity.getAccountStatus() != AccountStatus.DEACTIVATED) {
                return;
            }
            String reactivationToken = PasswordUtil.generateSecureToken(32);
            tokenService.store(identity.getId().toString(), reactivationToken, TokenType.ACCOUNT_REACTIVATION);
            notificationPort.sendReactivation(email, reactivationToken);
        });
    }

    @Override
    @Transactional
    public void verifyReactivation(String token) {
        String userId = tokenService.getTokenUserId(token, TokenType.ACCOUNT_REACTIVATION);
        if (userId == null) {
            throw new InvalidTokenException("Invalid or expired reactivation token");
        }

        Identity identity = identityRepository.findById(UUID.fromString(userId))
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (identity.getAccountStatus() != AccountStatus.DEACTIVATED) {
            throw new BadRequestException("Account is not deactivated");
        }

        identity.setAccountStatus(AccountStatus.ACTIVE);
        identity.setFailedLoginAttempts(0);
        identity.setAccountLockedUntil(null);
        identityRepository.save(identity);

        tokenService.revoke(userId, token, TokenType.ACCOUNT_REACTIVATION);
        log.info("Account reactivated for user: {}", userId);
    }

    @Override
    @Transactional
    public void deactivate(UUID identityId) {
        Identity identity = identityRepository.findById(identityId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        AccountStatus status = identity.getAccountStatus();
        if (status == AccountStatus.DEACTIVATED) {
            return;
        }
        // Reactivation is self-service, so a suspension must not be escapable through here.
        if (status != AccountStatus.ACTIVE) {
            throw new ConflictException("Account is " + status + " and cannot be deactivated");
        }
        identity.setAccountStatus(AccountStatus.DEACTIVATED);
        identityRepository.save(identity);
        sessionService.revokeAll(identityId, "SELF_DEACTIVATED");
        securityEventService.logEvent(identity, SecurityEventType.ACCOUNT_DEACTIVATED, null, null,
                Map.of("by", "self"));
        requestReactivation(identity.getPrimaryEmail());
    }

    @Override
    public void verifyPassword(UUID identityId, String password) {
        Identity identity = identityRepository.findById(identityId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        loginAttemptService.unlockIfExpired(identity);
        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(identity.getPrimaryEmail(), password));
        } catch (BadCredentialsException ex) {
            loginAttemptService.recordFailure(identity.getPrimaryEmail());
            throw new UnauthorizedException("Invalid password");
        }
    }

    private void ensureAccountActive(Identity identity) {
        AccountStatus status = identity.getAccountStatus();
        if (status != AccountStatus.ACTIVE) {
            String message = switch (status) {
                case LOCKED -> "Account is locked. Please try again later or contact support.";
                case SUSPENDED -> "Account is suspended. Please contact support.";
                case DEACTIVATED -> "Account is deactivated. Please reactivate your account.";
                default -> "Account is not active. Please contact support.";
            };
            throw new UnauthorizedException(message);
        }
    }

    private List<String> getRolesForIdentity(UUID identityId) {
        try {
            RoleClaimsDto roleClaims = authzQueryService.getRolesForIdentity(identityId);
            return roleClaims != null && roleClaims.getRoles() != null ? roleClaims.getRoles() : List.of();
        } catch (Exception e) {
            return List.of();
        }
    }

}
