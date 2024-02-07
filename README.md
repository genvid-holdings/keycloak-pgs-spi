# PGS Identity Provider for Keycloak

An extension to [Keycloak](https://www.keycloak.org/) that provides support for Authentication with PGS.

PGS is play games services. A continuity requirement is that users are be logged in automatically if they are already authenticated with PGS and PGS is linked to a 3rd party identity provider.

- PGS authenticator will check if the provided playerid and auth code are valid and if they are, it will authenticate the user.
- Following any type of authenication, this spi will save player id to a dynamodb database.

The present extension addresses all these requirements.

## Installation

1. Make sure java and maven are installed
2. cd to keycloak-pgs-spi folder
3. `run mvn package`
4. Copy the jar file into the `providers` folder of the keycloak server folder

## Configuration

In Keycloak admin console:

// TODO

1. Add pgs authenticator in the authentication flow

## Pipelines and Versioning

On merge to main, the SPIs will be updated to the next patch version.
Releases are manually triggered via `release-to-prod` and `release-to-dev`

`release-to-prod` will update the current head of main to the next minor version, tag the release, generate the new jar files, and push them the tnr-keycloak-server's main branch. It will then trigger a release to prod

`release-to-dev` will generate the new jar files from head of main, push them to a feature branch on tnr-keycloak-server and then deploy that branch to dev. Note: the branch will NOT persist between runs
