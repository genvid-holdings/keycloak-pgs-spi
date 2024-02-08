package com.genvid.keycloak.auth.pgs;

import java.io.IOException;

import javax.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.storage.DatastoreProvider;
import org.keycloak.sessions.AuthenticationSessionModel;

import com.amazonaws.services.dynamodbv2.AmazonDynamoDB;
import com.amazonaws.services.dynamodbv2.AmazonDynamoDBClientBuilder;
import com.amazonaws.services.dynamodbv2.document.DynamoDB;
import com.amazonaws.services.dynamodbv2.document.Table;
import com.amazonaws.services.dynamodbv2.document.Item;

import com.google.api.client.auth.oauth2.BearerToken;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.googleapis.auth.oauth2.GoogleAuthorizationCodeTokenRequest;
import com.google.api.client.googleapis.auth.oauth2.GoogleTokenResponse;
import com.google.api.client.http.HttpExecuteInterceptor;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.JsonFactory;
import com.google.api.client.json.gson.GsonFactory;
import com.google.api.services.games.Games;
import com.google.api.services.games.model.ApplicationVerifyResponse;
import com.google.common.base.Optional;
import com.google.api.client.http.HttpRequest;

public class PGSAuthenticator implements Authenticator {
    private static AmazonDynamoDB client;
    private static DynamoDB dynamoDB;
    private String googleTokenEndpoint = "https://oauth2.googleapis.com/token";

    // Static HTTP transport factory used by the API to communicate with the
    // Game Services API.
    private static NetHttpTransport httpTransport = new NetHttpTransport();

    private static final Logger LOG = Logger.getLogger(PGSAuthenticator.class);

    public PGSAuthenticator(KeycloakSession session) {
        if (client == null) {
            AmazonDynamoDBClientBuilder builder = AmazonDynamoDBClientBuilder.standard();
            builder.setRegion("us-west-2");
            client = builder.build();
            dynamoDB = new DynamoDB(client);
        }
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {

        LOG.info("authenticator PGS called");
        MultivaluedMap<String, String> queryParams = context.getUriInfo().getQueryParameters();
        String playerID = queryParams.getFirst("pgs_player_id");
        String authcode = queryParams.getFirst("pgs_auth_code");
        LOG.infof("playerID [%s], authcode [%s]", playerID, authcode);
        boolean reportFailureOnAuthenticationFailure = queryParams.getFirst("fail_request_if_pgs_fails") != null;
        try {
            if (playerID == null || playerID == "") {
                if (reportFailureOnAuthenticationFailure) {
                    context.failure(AuthenticationFlowError.UNKNOWN_USER);
                } else {
                    context.attempted();
                }
                return;
            }

            AuthenticationSessionModel authSession = context.getAuthenticationSession();
            authSession.setClientNote("playerID", playerID);

            String clientSecret = System.getenv("PGS_CLIENT_SECRET");

            if (clientSecret != null && authcode != null) {
                // Check authentication Code
                Player player = new Player();
                player.setPlayerId(playerID);
                Optional<AuthenticationFlowError> authError = exchangeAuthCode(authcode, player);
                if (authError.isPresent()) {
                    LOG.error("PGS Login not successful");
                    context.attempted();
                    return;
                }
            } else if (authcode == null) {
                // TODO disallow bypass on prod
                LOG.info("authcode is empty");
            }

            KeycloakSession session = context.getSession();

            RealmModel realm = context.getRealm();
            String userId = this.getUserIdByPlayerID(playerID);
            if (userId == "") {
                LOG.infof("PlayerID is not linked %s", playerID);
                if (reportFailureOnAuthenticationFailure) {
                    context.failure(AuthenticationFlowError.UNKNOWN_USER);
                } else {
                    context.attempted();
                }
                return;

            }

            DatastoreProvider p = ((DatastoreProvider) session.getProvider(DatastoreProvider.class));
            UserModel existingUser = p.users().getUserById(realm, userId);
            if (existingUser == null) {
                LOG.warnf("Keycloak and DynamoDB diverged! User %s is unknown for playerid %s", userId, playerID);
                if (reportFailureOnAuthenticationFailure) {
                    context.failure(AuthenticationFlowError.UNKNOWN_USER);
                } else {
                    context.attempted();
                }
                return;
            }
            context.setUser(existingUser);
            LOG.infof("Successful login with PGS userID [%s], PlayerID [%s] ", userId, playerID);
            context.success();
        } catch (Exception e) {
            LOG.errorf("Unexpected issue during PGS authentication", e.getMessage());
            e.printStackTrace();
            if (reportFailureOnAuthenticationFailure) {
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
            } else {
                context.attempted();
            }
            return;
        }

    }

    private String getUserIdByPlayerID(String playerID) {
        Table table = dynamoDB.getTable("kc_pgs_players");

        Item item = table.getItem("playerID", playerID, "gamePlayerID", playerID);
        if (item == null) {
            return "";
        } else {
            return item.getString("userID");
        }
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void action(AuthenticationFlowContext context) {
    }

    @Override
    public void close() {
    }

    /**
     * Exchanges the authcode for an access token credential. The credential
     * is the associated with the given player.
     *
     * @param authCode - the non-null authcode passed from the client.
     * @param player   - the player object which the given authcode is
     *                 associated with.
     * @return the AuthenticationFlowError indicating the outcome of the exchange.
     */
    private Optional<AuthenticationFlowError> exchangeAuthCode(String authCode, Player player) {
        try {

            String clientSecret = System.getenv("PGS_GOOGLE_SECRET");
            String clientID = System.getenv("PGS_CLIENT_CLIENTID");
            String applicationId = System.getenv("PGS_GOOGLE_APPLICATIONID");
            // If the envs var aren't set, we can't access any APIs, so return
            // an error.
            if (clientSecret == null || clientID == null || applicationId == null) {
                LOG.error("PGS Google OAUTH client env vars not set properly");
                return Optional.of(AuthenticationFlowError.CREDENTIAL_SETUP_REQUIRED);
            }

            GoogleTokenResponse tokenResponse = new GoogleAuthorizationCodeTokenRequest(
                    httpTransport,
                    GsonFactory.getDefaultInstance(),
                    googleTokenEndpoint,
                    clientID,
                    clientSecret,
                    authCode,
                    "")
                    .execute();

            LOG.info("Exchanging authCode: " + authCode + " for token");
            Credential credential = new Credential.Builder(BearerToken.authorizationHeaderAccessMethod())
                    .setJsonFactory(com.google.api.client.json.gson.GsonFactory.getDefaultInstance())
                    .setTransport(httpTransport)
                    .setTokenServerEncodedUrl(googleTokenEndpoint)
                    .setClientAuthentication(new HttpExecuteInterceptor() {
                        @Override
                        public void intercept(HttpRequest request) throws IOException {
                        }
                    })
                    .build()
                    .setFromTokenResponse(tokenResponse);

            player.setCredential(credential);

            boolean ok = verifyPlayer(player, applicationId,
                    httpTransport, GsonFactory.getDefaultInstance());

            LOG.info("Google authcode exchange success: Player_id " + player.getPlayerId());
            return ok ? Optional.absent() : Optional.of(AuthenticationFlowError.ACCESS_DENIED);

        } catch (IOException e) {
            LOG.error(e.getMessage());
        }

        return Optional.of(AuthenticationFlowError.INTERNAL_ERROR);
    }

    /**
     * Checks that the access token has access to the Games API, and that
     * the player id used by the client matches the playerId associated
     * with the accessToken.
     *
     * @param player
     * @param applicationId
     * @param transport
     * @param jsonFactory
     * @return
     * @throws IOException
     */
    private boolean verifyPlayer(Player player, String applicationId, NetHttpTransport transport,
            JsonFactory jsonFactory) throws IOException {
        Games gamesAPI = new Games(transport, jsonFactory, player.getCredential());

        ApplicationVerifyResponse resp = gamesAPI.applications().verify(applicationId).execute();

        if (player.getPlayerId().equals(resp.getPlayerId())) {
            return true;
        }

        return false;
    }
}
