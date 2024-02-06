package com.genvid.keycloak.auth.device;

import org.apache.http.HttpStatus;
import org.jboss.logging.Logger;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.keycloak.models.KeycloakSession;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.core.Context;
import javax.ws.rs.core.UriInfo;
import javax.ws.rs.Produces;
import javax.ws.rs.Consumes;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.HeaderParam;
import javax.ws.rs.FormParam;
import java.util.HashMap;
import java.util.Map;
import java.net.URI;
import java.util.StringJoiner;
import java.util.Optional;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.io.IOException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.JsonProcessingException;

/**
 * { @code curl -v http://localhost:8080/realms/MILE/auth-custom/device }.
 */
public class DeviceProxyResource {

  private static final Logger LOG = Logger.getLogger(DeviceProxyResource.class);
  @Context
  private UriInfo uriInfo;
  private static String mileRealm = "/realms/MILE";
  private static String authPath = "/protocol/openid-connect/auth";
  private static String authDevicePath = "/protocol/openid-connect/auth/device";

  public DeviceProxyResource(KeycloakSession session) {
  }

  public static class AuthDeviceResponse {
    public String redirectUri;
  }

  @POST
  @Path("device")
  @Produces(MediaType.APPLICATION_JSON)
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  public Response deviceFlowWithPGS(
      @Context UriInfo uriInfo,
      @HeaderParam("Origin") String requestOrigin,
      @FormParam("pgs_player_id") String pgsPlayerId,
      @FormParam("pgs_auth_code") String pgsAuthCode,
      @FormParam("client_id") String clientId,
      @FormParam("scope") String scope,
      @FormParam("redirect_uri") String redirectUri,
      @FormParam("state") String state,
      @FormParam("response_mode") String responseMode,
      @FormParam("nonce") String nonce,
      @FormParam("response_type") String responseType,
      @FormParam("code_challenge") String codeChallenge,
      @FormParam("code_challenge_method") String codeChallengeMethod) {

    LOG.info("Device flow SPI called");
    this.uriInfo = uriInfo;

    Map<String, String> requestBodyParams = new HashMap<>();

    if (pgsPlayerId != null) {
      addParamToMap(requestBodyParams, "pgs_player_id", pgsPlayerId);
      LOG.infof("PlayerID supplied, will try silent login %s", pgsPlayerId);
    } else {
      LOG.info("No player ID. Will fall back to Device Flow");
    }

    addParamToMap(requestBodyParams, "client_id", clientId);
    addParamToMap(requestBodyParams, "pgs_auth_code", pgsAuthCode);
    addParamToMap(requestBodyParams, "code_challenge", codeChallenge);
    addParamToMap(requestBodyParams, "code_challenge_method", codeChallengeMethod);
    addParamToMap(requestBodyParams, "state", state);
    addParamToMap(requestBodyParams, "response_mode", responseMode);
    addParamToMap(requestBodyParams, "response_type", responseType);
    addParamToMap(requestBodyParams, "scope", scope);
    addParamToMap(requestBodyParams, "nonce", nonce);
    addParamToMap(requestBodyParams, "redirect_uri", redirectUri);
    addParamToMap(requestBodyParams, "fail_request_if_pgs_fails", "1");

    if (pgsPlayerId != null) {
      try {
        HttpResponse<String> responseFromPGS = this.sendPGSLoginRequest(requestBodyParams);
        if (responseFromPGS != null) {
          Response response = sendPGSLoginResponseOnSuccess(responseFromPGS, requestOrigin);
          if (response != null) {
            // PGS succeeded
            return response;
          }
        }
      } catch (Exception e) {
        // PGS flow threw an exception. Continue with Device Flow.
        LOG.warnf("Exception sending to PGS. Falling back on Device Flow: %s", e.getMessage());
      }
    }

    try {
      HttpResponse<String> deviceFlowResponse = sendDeviceFlowRequest(requestBodyParams);
      return sendDeviceFlowResponse(deviceFlowResponse, requestOrigin);
    } catch (Exception e) {
      LOG.errorf("Exception when initiating DeviceFlow: " + e.getMessage());
      return Response.status(500)
          .header("Access-Control-Allow-Origin", requestOrigin)
          .entity("Failed device flow")
          .build();
    }
  }

  private void addParamToMap(Map<String, String> requestBodyParams, String paramName, String paramValue) {
    if (paramValue != null) {
      requestBodyParams.put(paramName, paramValue);
    }
  }

  private Response sendPGSLoginResponseOnSuccess(HttpResponse<String> response, String requestOrigin)
      throws JsonProcessingException {
    if (response.statusCode() != HttpStatus.SC_MOVED_TEMPORARILY) {
      // Cannot proceed if PGS authenticator did not respond with success
      LOG.infof("PGS response code is not 302 %s", response.statusCode());
      return null;
    }
    Optional<String> location = response.headers().firstValue("Location");
    if (!location.isPresent() || location.get().isEmpty()) {
      LOG.info("location not supplied");
      return null;
    }

    LOG.info("Returning 200, PGS succeeded");
    AuthDeviceResponse resp = new AuthDeviceResponse();
    resp.redirectUri = location.get();
    ObjectMapper objectMapper = new ObjectMapper();
    String json = objectMapper.writeValueAsString(resp);
    return Response.status(Response.Status.OK)
        .entity(json)
        .header("Content-Type", "application/json")
        .header("Access-Control-Allow-Origin", requestOrigin)
        .build();
  }

  private Response sendDeviceFlowResponse(HttpResponse<String> httpResponse, String requestOrigin)
      throws JsonProcessingException {
    int statusCode = httpResponse.statusCode();
    String responseBody = httpResponse.body();
    Response.ResponseBuilder responseBuilder = Response.status(statusCode);

    if (responseBody != null) {
      responseBuilder.entity(responseBody);
    }
    responseBuilder.header("Access-Control-Allow-Origin", requestOrigin);
    return responseBuilder.build();
  }

  private HttpResponse<String> sendPGSLoginRequest(Map<String, String> requestBodyParams)
      throws IOException, InterruptedException {
    String requestBody = buildRequestBody(requestBodyParams);
    String baseUri = uriInfo.getBaseUri().toString();

    String endpoint = baseUri + mileRealm + authPath;

    endpoint = appendQueryParameters(endpoint, requestBodyParams);
    HttpClient httpClient = HttpClient.newHttpClient();

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(endpoint))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestBody))
        .build();

    try {
      HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
      return response;
    } finally {
      httpClient = null;
    }
  }

  private HttpResponse<String> sendDeviceFlowRequest(Map<String, String> requestBodyParams)
      throws IOException, InterruptedException {
    String requestBody = buildRequestBody(requestBodyParams);
    String baseUri = uriInfo.getBaseUri().toString();
    String endpoint = baseUri + mileRealm + authDevicePath;

    HttpClient httpClient = HttpClient.newHttpClient();

    HttpRequest request = HttpRequest.newBuilder()
        .uri(URI.create(endpoint))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .POST(HttpRequest.BodyPublishers.ofString(requestBody))
        .build();

    try {
      HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
      return response;
    } finally {
      httpClient = null;
    }
  }

  private static String appendQueryParameters(String url, Map<String, String> params) {
    StringJoiner sj = new StringJoiner("&");
    for (Map.Entry<String, String> entry : params.entrySet()) {
      sj.add(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "="
          + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
    }
    return url + "?" + sj.toString();
  }

  private static String buildRequestBody(Map<String, String> params) {
    StringJoiner sj = new StringJoiner("&");
    for (Map.Entry<String, String> entry : params.entrySet()) {
      sj.add(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8) + "="
          + URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
    }
    return sj.toString();
  }
}
