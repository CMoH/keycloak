package org.keycloak.protocol.auth41;

import io.quarkus.security.UnauthorizedException;
import jakarta.annotation.Nonnull;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import org.jboss.logging.Logger;
import org.jboss.resteasy.reactive.NoCache;
import org.keycloak.credential.OTPCredentialProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;


@Path("auth41")
public class Auth41Endpoint implements RealmResourceProvider {

    protected static final Logger logger = Logger.getLogger(Auth41Endpoint.class);

//    private Cors cors;

    private final KeycloakSession session;

    public Auth41Endpoint(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    @Override
    public void close() {
    }

    @Path("register")
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @NoCache
    public void registerDevice(Auth41DeviceRegistrationRequest request) {
        logger.tracef("Processing device registration request %s", request);

        if (StringUtil.isBlank(request.getDeviceToken()) || StringUtil.isBlank(request.getServerCode()) ||
                StringUtil.isBlank(request.getOtpCode()) || StringUtil.isBlank(request.getCorrelationId())) {
            logger.tracef("registerDevice: invalid request %s", request);
            throw new BadRequestException();
        }

        RealmModel realm = session.getContext().getRealm();
        Auth41Session auth41Session = Auth41SessionManager.getInstance().getSession(request.getCorrelationId());
        if (auth41Session == null || auth41Session.isExpired()) {
            logger.tracef("registerDevice: no valid auth41Session in realm %s matching request %s", realm.getName(), request);
            throw new BadRequestException("Invalid Auth41 session");
        }
        if (!realm.getId().equals(auth41Session.getRealmId())) {
            // TODO: notify intrusion detection system within keycloak
            logger.tracef("auth41Status: realm mismatch within request %s against realm %s (id=%s)", request, realm.getName(), realm.getId());
            throw new BadRequestException("Invalid Auth41 session");
        }
        AuthenticationSessionModel authSession = findAuthenticationSessionModel(realm, auth41Session);
        if (authSession == null) {
            throw new BadRequestException("Invalid authentication session");
        }
        UserModel user = authSession.getAuthenticatedUser();
        if (user == null) {
            logger.tracef("registerDevice: no valid user in realm %s matching request %s", realm.getName(), request);
            throw new UnauthorizedException("Invalid user");
        }

        // user validated, we can submit the data
        auth41Session.setReceivedUserLabel(request.getUserLabel());
        auth41Session.setReceivedOtpCode(request.getOtpCode());

        logger.tracef("registerDevice: auth41 enabled for user %s in realm %s by request %s", user.getUsername(), realm.getName(), request);
        authSession.setAuthNote(Auth41UpdateTotp.AUTH41_REGISTRATION_STATUS, Auth41UpdateTotp.STATUS_READY);

        // TODO: the things should only happen if the OTP credentials were validated - move to Auth41UpdateTotp bottom-half
        // TODO: add these entries to the user GUI
        user.setAttribute(Auth41FirebaseService.AUTH41_FIREBASE_DEVICE_TOKEN, List.of(request.getDeviceToken()));
        user.setAttribute(Auth41FirebaseService.AUTH41_SERVER_CODE, List.of(request.getServerCode()));
    }

    @Path("update")
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @NoCache
    public void updateDeviceRegistration(Auth41DeviceRegistrationRequest request) {
        logger.tracef("Updating registration request %s", request);

        // we don't need to correlate with a auth41 session, so we don't have a correlation id
        if (StringUtil.isBlank(request.getDeviceToken()) || StringUtil.isBlank(request.getServerCode()) ||
                StringUtil.isBlank(request.getOtpCode())) {
            logger.tracef("updateDeviceRegistration: invalid request %s", request);
            throw new BadRequestException();
        }

        RealmModel realm = session.getContext().getRealm();
        UserModel user = getUserForDevice(realm, request.getServerCode());
        if (user == null) {
            logger.tracef("updateDeviceRegistration: no valid user in realm %s matching request %s", realm.getName(), request);
            throw new UnauthorizedException("Invalid user");
        }

        // TODO: implement selectedCredentialsId - field also needed in the request
        if (!validateOTPCredential(request.getOtpCode(), realm, user, null)) {
            logger.tracef("updateDeviceRegistration: credential not validin realm %s matching request %s");
            throw new UnauthorizedException("Invalid credentials");
        }

        user.setAttribute(Auth41FirebaseService.AUTH41_FIREBASE_DEVICE_TOKEN, List.of(request.getDeviceToken()));
        logger.tracef("updateDeviceRegistration: auth41 device token updated for user %s in realm %s by request %s", user.getUsername(), realm.getName(), request);
    }

    /**
     * Handles OTP authentication requests.
     *
     * @return the authorization response.
     * @todo make the correlationId and selectedCredentialsId part of the request body, not the URL
     */
    @Path("verify")
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @NoCache
    public void verifyChallengeResponse(@QueryParam("correlationId") @Nonnull String correlationId,
                                        @Nonnull Auth41ChallengeResponse challengeResponse) {
        logger.tracef("Verifying auth41 with correlation id %s of challenge response %s", correlationId, challengeResponse);

        if (StringUtil.isBlank(challengeResponse.getOtpCode())) {
            throw new BadRequestException("Missing OTP code");
        }

        Instant serverReceiveTimestamp = Instant.now();

        RealmModel realm = session.getContext().getRealm();
        if (realm == null) {
            throw new NotFoundException();
        }
        if (realm.getOTPPolicy() == null) {
            throw new BadRequestException("Invalid OTP policy");
        }
        Auth41Session auth41Session = Auth41SessionManager.getInstance().getSession(correlationId);
        if (auth41Session == null) {
            throw new BadRequestException("Invalid auth41 session");
        }
        if (!realm.getId().equals(auth41Session.getRealmId())) {
            // TODO: notify intrusion detection system within keycloak
            logger.tracef("auth41Status: realm mismatch for correlation id %s against realm %s (id=%s)", correlationId, realm.getName(), realm.getId());
            throw new BadRequestException("Invalid Auth41 session");
        }

        AuthenticationSessionModel authSession = findAuthenticationSessionModel(realm, auth41Session);
        if (authSession == null) {
            throw new BadRequestException("Invalid authentication session");
        }
        UserModel user = authSession.getAuthenticatedUser();
        if (user == null) {
            throw new UnauthorizedException("Invalid user");
        }

        auth41Session.setReceivedOtpCode(challengeResponse.getOtpCode());
        auth41Session.setReceivedSelectedCredentialId(challengeResponse.getSelectedCredentialId());
        auth41Session.setReceiveTimestamp(serverReceiveTimestamp);

        logger.tracef("verify: auth41 succeeded for user %s in realm %s by request %s", user.getUsername(), realm.getName());
        authSession.setAuthNote(Auth41Authenticator.AUTH41_VERIFICATION_STATUS, Auth41Authenticator.STATUS_READY);
    }

    @Path("status")
    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @NoCache
    public Map<String, String> auth41Status(@QueryParam("correlationId") String correlationId) {
        RealmModel realm = session.getContext().getRealm();
        if (realm == null) {
            throw new NotFoundException();
        }
        if (realm.getOTPPolicy() == null) {
            throw new BadRequestException("Invalid OTP policy");
        }
        Auth41Session auth41Session = Auth41SessionManager.getInstance().getSession(correlationId);
        if (auth41Session == null) {
            // TODO: refresh the QR code if session expires?
            logger.tracef("auth41Status: no valid auth41Session in realm %s matching correlation ID %s", realm.getName(), correlationId);
            throw new BadRequestException("Invalid Auth41 session");
        }
        if (!realm.getId().equals(auth41Session.getRealmId())) {
            // TODO: notify intrusion detection system within keycloak
            logger.tracef("auth41Status: realm mismatch for correlation id %s against realm %s (id=%s)", correlationId, realm.getName(), realm.getId());
            throw new BadRequestException("Invalid Auth41 session");
        }
        AuthenticationSessionModel authSession = findAuthenticationSessionModel(realm, auth41Session);
        if (authSession == null) {
            throw new BadRequestException("Invalid authentication session");
        }

        String status = authSession.getAuthNote(Auth41UpdateTotp.AUTH41_REGISTRATION_STATUS);
        if (status == null)
            status = authSession.getAuthNote(Auth41Authenticator.AUTH41_VERIFICATION_STATUS);
        if (status == null)
            return null;

        Map<String, String> result = new HashMap<>();
        result.put("status", status);
        if (auth41Session.getReceivedOtpCode() != null) {
            result.put("otpCode", auth41Session.getReceivedOtpCode());
        }
        if (auth41Session.getReceivedUserLabel() != null) {
            result.put("userLabel", auth41Session.getReceivedUserLabel());
        }
        return result;
    }


    protected AuthenticationSessionModel findAuthenticationSessionModel(RealmModel realm, Auth41Session auth41Session) {
        RootAuthenticationSessionModel rootAuthenticationSession = session.authenticationSessions().getRootAuthenticationSession(realm, auth41Session.getKeycloakAuthenticationSessionId());
        if (rootAuthenticationSession == null) {
            return null;
        }

        String correlationId = auth41Session.getCorrelationId();
        return rootAuthenticationSession.getAuthenticationSessions().values().stream()
                .filter(authenticationSessionModel -> correlationId.equals(authenticationSessionModel.getAuthNote(Auth41Authenticator.AUTH41_SESSION_ID)))
                .findFirst()
                .orElse(null);
    }

    protected UserModel getUserForDevice(RealmModel realm, String serverCode) {
        List<UserModel> users = session.users().searchForUserByUserAttributeStream(realm, Auth41FirebaseService.AUTH41_SERVER_CODE, serverCode)
                .limit(2)
                .collect(Collectors.toList());
        if (users.isEmpty()) {
            return null;
        } else if (users.size() > 1) {
            logger.tracef("found more than one user for device %s", serverCode);
            return null;
        } else {
            return users.get(0);
        }
    }

    protected boolean validateOTPCredential(String otpCode, RealmModel realm, UserModel user, String credentialsId) {
        OTPCredentialProvider otpCredentialProvider = session.getProvider(OTPCredentialProvider.class);
        if (credentialsId == null) {
            OTPCredentialModel otpCredentialModel = otpCredentialProvider.getDefaultCredential(session, realm, user);
            credentialsId = otpCredentialModel == null ? "" : otpCredentialModel.getId();
        }
        return user.credentialManager().isValid(new UserCredentialModel(credentialsId, otpCredentialProvider.getType(), otpCode));
    }
}
