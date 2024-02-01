package com.genvid.keycloak.auth.pgs;

import java.util.HashMap;
import java.util.Map;
import java.io.IOException;
import java.io.StringReader;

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

import software.amazon.awssdk.services.dynamodb.DynamoDbClient;
import software.amazon.awssdk.services.dynamodb.model.*;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;

import java.io.IOException;
import java.io.File;
import java.io.FileReader;

import com.google.api.client.auth.oauth2.BearerToken;
import com.google.api.client.auth.oauth2.Credential;
import com.google.api.client.googleapis.auth.oauth2.GoogleAuthorizationCodeTokenRequest;
import com.google.api.client.googleapis.auth.oauth2.GoogleClientSecrets;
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
    // Static HTTP transport factory used by the API to communicate with the
    // Game Services API.
    private static NetHttpTransport HTTPTransport = new NetHttpTransport();

    private static final Logger LOG = Logger.getLogger(PGSAuthenticator.class);

    public PGSAuthenticator(KeycloakSession session) {
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        System.out.println("authenticator PGS called");
        MultivaluedMap<String, String> queryParams = context.getUriInfo().getQueryParameters();
        String playerID = queryParams.getFirst("pgs_player_id");
        String authcode = queryParams.getFirst("pgs_auth_code");
        boolean reportFailureOnAuthenticationFailure = queryParams.getFirst("fail_request_if_pgs_fails") != null;

        if (playerID == null || playerID == "") {
            System.out.println("PlayerID param not present");
            if (reportFailureOnAuthenticationFailure)
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
            else
                context.attempted();
            return;
        }

        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        authSession.setClientNote("playerID", playerID);

        LOG.infof("PlayerID from request %s", playerID);

        String clientSecret = System.getenv("PGS_CLIENT_SECRET");

        if (clientSecret != null && authcode != null) {
            // Check authentication Code
            Player player = new Player();
            player.setPlayerId(playerID);
            Optional<AuthenticationFlowError> auth_error = exchangeAuthCode(authcode, player);
            LOG.info("Secret and auth are not null, doing the check");
            if (auth_error.isPresent()) {
                LOG.error("PGS Login not successful");
                context.attempted();
                return;
            }
        } else if (clientSecret == null) {
            LOG.info("Secret is empty");
        } else if (authcode == null) {
            LOG.info("authcode is empty");
        }

        KeycloakSession session = context.getSession();

        RealmModel realm = context.getRealm();
        String userId = this.getUserIdByPlayerID(playerID);
        if (userId == "") {
            LOG.infof("PlayerID is not linked %s", playerID);
            if (reportFailureOnAuthenticationFailure)
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
            else
                context.attempted();
            return;

        }

        DatastoreProvider p = ((DatastoreProvider) session.getProvider(DatastoreProvider.class));
        UserModel existingUser = p.users().getUserById(realm, userId);
        if (existingUser == null) {
            LOG.warnf("Keycloak and DynamoDB diverged! User %s is unknown for playerid %s", userId, playerID);
            if (reportFailureOnAuthenticationFailure)
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
            else
                context.attempted();
            return;
        }
        System.out.println("PGS authenticator success!");
        context.setUser(existingUser);
        LOG.infof("Successful login with PGS userID [%s], PlayerID [%s] ", userId, playerID);
        context.success();
    }

    private String getUserIdByPlayerID(String playerID) {
        DynamoDbClient dynamoDbClient = DynamoDbClient.builder()
                .region(software.amazon.awssdk.regions.Region.US_WEST_2)
                .credentialsProvider(DefaultCredentialsProvider.create())
                .build();
        try {
            dynamoDbClient.describeTable(DescribeTableRequest.builder().tableName("kc_pgs_players").build());
            return this.getItem(dynamoDbClient, playerID);
        } catch (ResourceNotFoundException e) {
            LOG.errorf("Expected dynamodb resource does not exist in the current AWS environment %s", e.getMessage());
            return ""; // Table does not exist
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

    private String getItem(DynamoDbClient dynamoDbClient, String playerID) {
        Map<String, AttributeValue> key = new HashMap<>();

        key.put("playerID", AttributeValue.builder().s(playerID).build());
        key.put("gamePlayerID", AttributeValue.builder().s(playerID).build());

        GetItemRequest getItemRequest = GetItemRequest.builder()
                .tableName("kc_pgs_players")
                .key(key)
                .build();

        GetItemResponse getItemResponse = dynamoDbClient.getItem(getItemRequest);
        Map<String, AttributeValue> item = getItemResponse.item();
        if (item != null && !item.isEmpty()) {
            return item.get("userID").s();
        }
        return "";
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

            // PGS_CLIENT_SECRET is a json string containing the contents of the
            // client_secret.json file downloaded from the Google API
            // console.
            String clientSecret = System.getenv("PGS_CLIENT_SECRET");

            // If the env var isn't set, we can't access any APIs, so return
            // an error.
            if (clientSecret == null) {
                System.out.println("env var PGS_CLIENT_SECRET not set");

                return Optional.of(AuthenticationFlowError.INTERNAL_ERROR);
            }

            GoogleClientSecrets clientSecrets = GoogleClientSecrets.load(
                    GsonFactory.getDefaultInstance(), new StringReader(clientSecret));

            // Extract the application id of the game from the client id.
            String applicationId = extractApplicationId(clientSecrets
                    .getDetails().getClientId());

            GoogleTokenResponse tokenResponse = new GoogleAuthorizationCodeTokenRequest(
                    HTTPTransport,
                    GsonFactory.getDefaultInstance(),
                    "https://oauth2.googleapis.com/token",
                    clientSecrets.getDetails().getClientId(),
                    clientSecrets.getDetails().getClientSecret(),
                    authCode,
                    "")
                    .execute();

            System.out.println("hasRefresh == " + (tokenResponse.getRefreshToken() != null));
            System.out.println("Exchanging authCode: " + authCode + " for token");
            Credential credential = new Credential.Builder(BearerToken.authorizationHeaderAccessMethod())
                    .setJsonFactory(com.google.api.client.json.gson.GsonFactory.getDefaultInstance())
                    .setTransport(HTTPTransport)
                    .setTokenServerEncodedUrl("https://www.googleapis.com/oauth2/v4/token")
                    .setClientAuthentication(new HttpExecuteInterceptor() {
                        @Override
                        public void intercept(HttpRequest request) throws IOException {
                        }
                    })
                    .build()
                    .setFromTokenResponse(tokenResponse);

            player.setCredential(credential);

            boolean ok = verifyPlayer(player, applicationId,
                    HTTPTransport, GsonFactory.getDefaultInstance());

            System.out.println("PGS verification success: Player_id " + player.getPlayerId());

            return ok ? Optional.absent() : Optional.of(AuthenticationFlowError.ACCESS_DENIED);

        } catch (IOException e) {
            e.printStackTrace();
        }

        return Optional.of(AuthenticationFlowError.INTERNAL_ERROR);
    }

    /**
     * Small helper function to parse the client id string and extract the
     * application Id to use with the Games API.
     *
     * @param clientId - the client id for the web app.
     * @return the applicationId, or empty string if a problem.
     */
    private String extractApplicationId(String clientId) {
        // Grab the digits before the -.
        int idx = clientId.indexOf("-");
        return (idx > 0) ? clientId.substring(0, idx) : "";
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
