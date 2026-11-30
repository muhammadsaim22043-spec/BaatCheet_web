# Final Project Findings Report — CloudChat Serverless Application

**Course:** Introduction to Cloud Computing (Fall 2026)  
**Section:** BCS 9A  
**Instructor:** Muhammad Kamran | **TA:** Burhan Shahzad  

---

## 1. Executive Summary & Application Overview

For this project, I designed and built **CloudChat**, a serverless web application on **AWS Amplify Gen 2** for person-to-person (direct) and group text messaging, image sharing, and file sharing. Instead of provisioning or managing traditional EC2 virtual machines or long-running Express servers, the entire system operates on managed, event-driven AWS serverless services within the AWS Free Tier:
- **Amazon Cognito** with **Google OAuth 2.0 federation** for user authentication and JWT issuance.
- **Cognito User Pool Groups (`Admins` and `Users`)** paired with an automated **Post Confirmation AWS Lambda trigger** (`amplify/auth/post-confirmation/handler.ts`) that invokes `AdminAddUserToGroupCommand` whenever a new user signs up.
- **Dual Serverless APIs**:
  1. **AWS AppSync (GraphQL API)** backed by **Amazon DynamoDB** (`amplify/data/resource.ts`) for real-time conversations and messages protected by Cognito User Pool and group-level authorization rules.
  2. **Amazon API Gateway + AWS Lambda (REST API)** (`amplify/functions/rest-api/handler.ts`) protected by a `CognitoUserPoolsAuthorizer`, providing system diagnostics (`GET /api/stats`) and group-enforced content moderation (`POST /api/moderate`).
- **Amazon S3 (`cloudChatMediaStorage`)** for storing and serving user-uploaded pictures (`media/images/*`) and documents (`media/files/*`) via presigned URLs.
- **Amazon CloudWatch** for centralized observability via structured JSON Lambda logs, a custom CloudWatch Dashboard (`CloudChat-Serverless-Monitoring`), and proactive error alarms.

---

## 2. CI/CD Pipeline & Static/Security Analysis Findings (Requirement 6)

In addition to AWS Amplify's continuous deployment pipeline (`amplify.yml`), I configured a multi-stage **GitHub Actions CI workflow** (`.github/workflows/ci.yml`) that executes five automated verification checks on every push and pull request:

1. **Linting (`ESLint`)**: Enforced TypeScript type safety and React Hooks rules across both `src/` and `amplify/`. *Finding & Fix*: Caught unused parameters and strict type imports during initial development, which were resolved using explicit TypeScript `type` imports.
2. **Code Formatting (`Prettier`)**: Enforced consistent 2-space indentation, single quotes, and trailing commas across all `.ts`, `.tsx`, and `.css` files.
3. **Secret Scanning (`Gitleaks`)**: Scanned the full git commit history for accidentally committed AWS access keys or OAuth secrets. *Finding & Fix*: Instead of hardcoding Google OAuth credentials in `amplify/auth/resource.ts`, credentials are referenced securely via Amplify Gen 2's `secret('GOOGLE_CLIENT_ID')` and `secret('GOOGLE_CLIENT_SECRET')` backed by AWS Systems Manager Parameter Store.
4. **Static Code Analysis (`GitHub CodeQL`)**: Analyzed the TypeScript AST for injection vulnerabilities, unsafe data flows, and DOM XSS risks. *Finding & Fix*: Sanitized uploaded S3 filenames (`file.name.replace(/[^a-zA-Z0-9._-]/g, '_')`) before constructing S3 object keys.
5. **Dependency Vulnerability Scanning (`Snyk` & `npm audit`)**: Checked the dependency tree for known CVEs. *Finding & Fix*: The initial CI run flagged 6 vulnerabilities (including 2 critical prototype-pollution RCE advisories in `tinypool <=2.1.1` and moderate advisories in `@vitest/mocker` and `esbuild`) pulled in transitively by `vitest@2.1.6`. Running `npm audit fix --force` upgraded `vitest` to `5.1.2`, resolving all vulnerabilities to zero high/critical CVEs.

---

## 3. Key Learnings & Impact on Understanding Serverless Cloud Development

Building CloudChat fundamentally transformed my understanding of cloud architecture in four ways:
1. **Identity as the Security Perimeter**: In serverless applications, IAM and Amazon Cognito replace traditional session servers. Learning how a single Cognito JWT can simultaneously authorize GraphQL mutations in AppSync, authenticate REST calls at the API Gateway edge via `CognitoUserPoolsAuthorizer`, and scope S3 bucket prefixes (`media/images/*`) showed how declarative authorization reduces boilerplate security code.
2. **Event-Driven Identity Hooks**: Implementing the Cognito Post Confirmation Lambda trigger demonstrated how cloud services emit lifecycle events that can be intercepted by serverless functions to automate RBAC (automatically assigning new Google OAuth users to the `Users` group).
3. **Comparing GraphQL (AppSync) vs. REST (API Gateway + Lambda)**: Using both API paradigms side-by-side clarified their trade-offs—AppSync excels at CRUD data modeling and real-time subscriptions directly over DynamoDB, whereas API Gateway + Lambda is ideal for custom business logic, third-party integrations, and specialized role enforcement (`POST /api/moderate`).
4. **Infrastructure-as-Code (IaC) & Observability**: Defining CloudWatch Dashboards and Alarms directly in TypeScript via the AWS CDK inside `amplify/backend.ts` proved that monitoring should not be an afterthought configured manually in a console, but version-controlled alongside application code.
