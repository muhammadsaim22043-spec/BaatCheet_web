# CloudChat — Serverless P2P & Group Text, Image & File Sharing on AWS Amplify

**Course:** Introduction to Cloud Computing (Final Project — Fall 2026, Section BCS 9A)  
**Department of Computer Science, FAST-NU, Lahore**

CloudChat is a serverless web application built on **AWS Amplify Gen 2** that enables person-to-person (direct) and group text messaging, image sharing, and file sharing. It implements every requirement of the Introduction to Cloud Computing final project specification.

---

## Architecture Diagram

```mermaid
flowchart TB
    subgraph Client["Client Tier (Browser)"]
        UI["React + TypeScript SPA<br/>(Hosted on AWS Amplify Hosting + CloudFront CDN)"]
    end

    subgraph AuthTier["1 & 2. Authentication & Group Authorization"]
        Google["Google OAuth 2.0<br/>Identity Provider"]
        Cognito["Amazon Cognito User Pool<br/>Groups: 'Admins' & 'Users'"]
        PostConfirm["AWS Lambda:<br/>post-confirmation Trigger<br/>(AdminAddUserToGroup -> 'Users')"]
    end

    subgraph ApiTier["3. Serverless APIs (Protected by Cognito JWT)"]
        AppSync["AWS AppSync<br/>Serverless GraphQL API"]
        ApiGW["Amazon API Gateway<br/>REST API (/api/stats, /api/moderate)"]
        RestLambda["AWS Lambda:<br/>cloudchat-rest-api"]
    end

    subgraph StorageTier["4. Serverless Persistence & Media Storage"]
        DynamoDB[("Amazon DynamoDB<br/>UserProfile, Conversation, Message")]
        S3[("Amazon S3 Bucket<br/>media/images/* & media/files/*")]
    end

    subgraph MonitoringTier["7. Observability & Monitoring"]
        CWLogs["Amazon CloudWatch Logs<br/>Structured JSON Logs"]
        CWDash["Amazon CloudWatch Dashboard<br/>Invocations, Latency, 4xx/5xx"]
        CWAlarms["Amazon CloudWatch Alarms<br/>RestApi & PostConfirmation Errors >= 1"]
    end

    subgraph CICDTier["5 & 6. CI/CD & Quality Pipeline"]
        GitHub["GitHub Repository (main)"]
        GHActions["GitHub Actions CI<br/>ESLint, Prettier, Gitleaks, CodeQL, Snyk"]
        AmplifyPipe["AWS Amplify CI/CD Pipeline<br/>(amplify.yml auto-deploy)"]
    end

    UI <-->|"1. OAuth Redirect"| Google
    Google <-->|"Federated Token"| Cognito
    Cognito -->|"On User Sign-Up"| PostConfirm
    PostConfirm -->|"Assign Default Group 'Users'"| Cognito

    UI <-->|"2. GraphQL Queries/Mutations<br/>(Cognito User Pool Auth)"| AppSync
    AppSync <--> DynamoDB

    UI <-->|"3. REST GET /api/stats & POST /api/moderate<br/>(CognitoUserPoolsAuthorizer)"| ApiGW
    ApiGW <--> RestLambda

    UI <-->|"4. Presigned PutObject / GetObject<br/>(Cognito Identity Pool IAM)"| S3

    PostConfirm --> CWLogs
    RestLambda --> CWLogs
    ApiGW --> CWDash
    RestLambda --> CWDash
    RestLambda --> CWAlarms
    PostConfirm --> CWAlarms

    GitHub --> GHActions
    GitHub --> AmplifyPipe
    AmplifyPipe --> UI
```

---

## How Each Course Requirement Is Fulfilled

| # | Project Requirement | Implementation in This Repository |
|---|---|---|
| **1** | **Authentication**: Sign in with Google through Amazon Cognito | Configured in [`amplify/auth/resource.ts`](amplify/auth/resource.ts) under `loginWith.externalProviders.google` with OAuth scopes `['email', 'profile', 'openid']`. |
| **2** | **Cognito Groups + Post Confirmation Trigger**: Two groups (`Admins`, `Users`) & auto-assign default group | Groups `['Admins', 'Users']` declared in [`amplify/auth/resource.ts`](amplify/auth/resource.ts). Post-confirmation Lambda in [`amplify/auth/post-confirmation/handler.ts`](amplify/auth/post-confirmation/handler.ts) calls `AdminAddUserToGroupCommand` to place every new user in `Users`. |
| **3** | **Serverless APIs**: One GraphQL API (AppSync) and one REST API (API Gateway + Lambda), both Cognito-protected | **GraphQL API**: [`amplify/data/resource.ts`](amplify/data/resource.ts) defines `UserProfile`, `Conversation`, and `Message` models protected by `userPool` (`allow.authenticated()`, `allow.owner()`, `allow.groups(['Admins'])`).<br/>**REST API**: [`amplify/functions/rest-api/handler.ts`](amplify/functions/rest-api/handler.ts) & [`amplify/backend.ts`](amplify/backend.ts) expose `GET /api/stats` and `POST /api/moderate` protected by `CognitoUserPoolsAuthorizer`. |
| **4** | **Storage**: Amazon S3 to upload and view pictures (and files) | Configured in [`amplify/storage/resource.ts`](amplify/storage/resource.ts) with `media/images/*` and `media/files/*` prefixes accessible to authenticated users and manageable by `Admins`. |
| **5** | **CI/CD**: Connect GitHub repo to AWS Amplify for auto-build & deploy on push to `main` |Configured via [`amplify.yml`](amplify.yml) which runs `npx ampx pipeline-deploy` for the backend and `npm run build` for the Vite frontend. |
| **6** | **Pipeline Checks**: GitHub Actions workflow with ESLint, Prettier, Gitleaks, CodeQL, and Snyk | Defined in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) running on every `push` and `pull_request`. |
| **7** | **Monitoring**: Amazon CloudWatch Logs, Dashboard, and Alarms | Provisioned via CDK in [`amplify/backend.ts`](amplify/backend.ts) (`CloudChat-Serverless-Monitoring` dashboard + `CloudChat-RestApi-Errors-Alarm` and `CloudChat-PostConfirmation-Errors-Alarm`) and structured JSON logging in both Lambda functions. |
| **8** | **Deployment**: Hosted on AWS Amplify with a live URL | Ready for 1-click connection in AWS Amplify Console; see [`docs/DEPLOYMENT_GUIDE.md`](docs/DEPLOYMENT_GUIDE.md). |

---

## Running Locally & Deploying to AWS

### 1. Local Development
```bash
npm install
npm run dev
```
Open `http://localhost:5173`. The app boots with an interactive Local/Cloud hybrid mode so you can immediately test:
- Direct P2P and Group conversations
- Uploading and viewing images (`media/images/*`) and files (`media/files/*`)
- Switching between the `Users` and `Admins` Cognito groups to verify `200 OK` vs `403 Forbidden` on the REST API moderation endpoint
- Inspecting live CloudWatch structured JSON logs

### 2. Deploying to AWS Amplify
Follow the complete step-by-step guide in [`docs/DEPLOYMENT_GUIDE.md`](docs/DEPLOYMENT_GUIDE.md).
