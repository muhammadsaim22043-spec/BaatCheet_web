# Step-by-Step AWS Amplify & Google OAuth Deployment Guide

Follow these exact steps to deploy **CloudChat** to your AWS Free Tier account and take the required screenshots for your submission PDF (`RollNumber_FinalProject.pdf`).

---

## Step 1: Create Google OAuth 2.0 Credentials

1. Open the [Google Cloud Console — Credentials page](https://console.cloud.google.com/apis/credentials).
2. Create a new project (e.g., `CloudChat-FAST-Project`) and configure the **OAuth consent screen** (External, add your email as test user).
3. Click **Create Credentials -> OAuth client ID** and choose **Web application**.
4. Copy the **Client ID** and **Client Secret**.
5. Once your Amplify sandbox or app deploys Cognito, add your Cognito domain callback URI to **Authorized redirect URIs**:
   ```text
   https://<your-cognito-domain>.auth.<region>.amazoncognito.com/oauth2/idpresponse
   ```

---

## Step 2: Push Repository to GitHub

1. Create a new GitHub repository (make sure your instructor and TA have access).
2. Push this project to the `main` branch:
   ```bash
   git init
   git add .
   git commit -m "Initial commit: CloudChat Serverless AWS Amplify Gen 2 app"
   git branch -M main
   git remote add origin https://github.com/<your-username>/<your-repo>.git
   git push -u origin main
   ```
3. Go to the **Actions** tab in your GitHub repository to watch the `CloudChat CI — Quality & Security Pipeline` workflow run all 5 checks:
   - **ESLint** (linting)
   - **Prettier** (code formatting)
   - **Gitleaks** (secret scanning)
   - **CodeQL** (static code analysis)
   - **Snyk & npm audit** (dependency vulnerability scanning)
   *(Optional: Add `SNYK_TOKEN` under GitHub Repo Settings -> Secrets and variables -> Actions from your free [snyk.io](https://snyk.io) account).*

---

## Step 3: Connect GitHub Repository to AWS Amplify (Requirement 5 & 8)

1. Sign in to the **AWS Management Console** (stay in a single region, e.g., `us-east-1`).
2. Open **AWS Amplify** -> click **Create new app** -> choose **GitHub**.
3. Select your repository and the `main` branch.
4. AWS Amplify automatically detects [`amplify.yml`](../amplify.yml).
5. Under **App settings -> Environment variables / Secrets**, add the two secrets referenced by `amplify/auth/resource.ts`:
   - `GOOGLE_CLIENT_ID` = `<your-google-oauth-client-id>`
   - `GOOGLE_CLIENT_SECRET` = `<your-google-oauth-client-secret>`
6. Click **Save and deploy**.
7. Every push to `main` will automatically build the backend (`Cognito`, `PostConfirmation Lambda`, `AppSync GraphQL`, `API Gateway REST API + Lambda`, `S3 Bucket`, and `CloudWatch Dashboard & Alarms`) and deploy the frontend to an `https://main.<app-id>.amplifyapp.com` live URL.

---

## Step 4: Verify & Take Screenshots for Submission

1. **Amplify Build & Deployment Pipeline**: Take a screenshot of the AWS Amplify Console showing the green `Deployed` status on the `main` branch and the live `amplifyapp.com` link.
2. **GitHub Actions CI Workflow**: Take a screenshot of the GitHub Actions run showing all check jobs passing.
3. **Cognito Groups & Post Confirmation Trigger**:
   - Sign in with Google on your live Amplify URL.
   - Open **Amazon Cognito -> User pools -> Users -> Groups** and verify your Google account was automatically added to the `Users` group by the `post-confirmation` Lambda trigger.
4. **Amazon CloudWatch Monitoring**:
   - Open **Amazon CloudWatch -> Dashboards -> `CloudChat-Serverless-Monitoring`** to view the Lambda invocations, duration, and API Gateway metrics graphs.
   - Open **Amazon CloudWatch -> Alarms** to show `CloudChat-RestApi-Errors-Alarm` and `CloudChat-PostConfirmation-Errors-Alarm`.
   - Open **Amazon CloudWatch -> Log groups** to show the structured JSON logs emitted by the Lambda functions.
