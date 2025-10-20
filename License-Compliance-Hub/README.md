# Digital Rights Enforcement Smart Contract

## Overview

The Digital Rights Enforcement smart contract is a comprehensive blockchain-based system designed to automate the management and enforcement of intellectual property licenses and digital rights. Built on the Stacks blockchain using Clarity, this contract provides a complete solution for asset registration, license management, compliance tracking, and automated enforcement.

## Features

### Core Capabilities

- **Asset Registration**: Register and manage digital assets with ownership tracking and royalty configurations
- **License Templates**: Create reusable license configurations with customizable terms and permissions
- **License Issuance**: Grant licenses to users based on templates with optional custom terms
- **Permission Management**: Granular control over user operations (view, download, modify, distribute, etc.)
- **Compliance Tracking**: Monitor user behavior, violations, and trust scores
- **Automated Enforcement**: Automatic penalties, suspensions, and revocations based on violations
- **Usage Analytics**: Comprehensive audit trail of all asset access attempts
- **Revenue Accounting**: Track license fees, usage fees, penalties, and royalty distributions
- **Geographic Restrictions**: Enforce location-based access controls

### License Categories

- Basic (Tier 0)
- Commercial (Tier 1)
- Exclusive (Tier 2)
- Royalty-Free (Tier 3)
- Subscription (Tier 4)

### Permission Types

- View (0)
- Download (1)
- Modify (2)
- Distribute (3)
- Commercial Use (4)
- Sublicense (5)

### License States

- Active (0)
- Expired (1)
- Suspended (2)
- Revoked (3)

## Data Structures

### Digital Assets

Stores information about registered digital assets:
- Current owner and original creator
- Asset title and description
- Registration timestamp
- License count
- Royalty percentage
- Enabled status

### License Templates

Reusable license configurations containing:
- Category type and descriptive information
- Pricing and validity period
- Usage limits and permitted operations
- Geographic restrictions
- Commercial use, sublicensing, and modification rights
- Attribution requirements

### Issued Licenses

Individual license grants with:
- Grant and expiration timestamps
- Payment information
- Usage tracking (current count and maximum allowed)
- License state and geographic restrictions
- Special terms and penalty accumulation

### Compliance Records

User account monitoring including:
- Violation count and history
- Suspension status and duration
- Trust score (0-1000)
- Active license count

### Enforcement Log

Historical record of all enforcement actions:
- Affected asset and account
- Violation type and description
- Penalty amount
- Enforcement timestamp and executor

### Usage Audit Trail

Detailed tracking of access attempts:
- Asset, account, and template identifiers
- Operation type and timestamp
- Geographic location (optional)
- Authorization result

## Public Functions

### Asset Management

#### register-digital-asset
```clarity
(register-digital-asset 
  (asset-id uint)
  (asset-owner principal)
  (asset-title (string-utf8 256))
  (asset-description (string-utf8 512))
  (royalty-basis-points uint))
```
Registers a new digital asset in the system. Can be called by the contract administrator or the asset owner. Royalty must be between 0-10000 basis points (0-100%).

### License Template Management

#### establish-license-template
```clarity
(establish-license-template
  (category-type uint)
  (template-name (string-utf8 128))
  (template-description (string-utf8 512))
  (pricing-baseline uint)
  (validity-period-blocks uint)
  (usage-limit-maximum uint)
  (permitted-operations (list 10 uint))
  (geographic-blacklist (list 20 (string-ascii 3)))
  (commercial-use-enabled bool)
  (sublicensing-enabled bool)
  (modification-rights-enabled bool)
  (attribution-mandatory bool))
```
Creates a reusable license template. Only callable by contract administrator. Returns the new template ID.

### License Issuance

#### issue-asset-license
```clarity
(issue-asset-license 
  (asset-id uint) 
  (recipient-account principal) 
  (template-id uint) 
  (override-duration (optional uint))
  (special-terms (optional (string-utf8 512))))
```
Issues a license to a user for a specific asset. Only the asset owner can issue licenses. Allows optional duration override and special terms.

### License Enforcement

#### terminate-asset-license
```clarity
(terminate-asset-license 
  (asset-id uint) 
  (license-holder principal) 
  (template-id uint) 
  (termination-reason (string-utf8 256)))
```
Permanently revokes a license with documented reason. Only asset owner can terminate licenses.

#### suspend-asset-license
```clarity
(suspend-asset-license 
  (asset-id uint) 
  (license-holder principal) 
  (template-id uint) 
  (suspension-duration-blocks uint) 
  (suspension-reason (string-utf8 256)))
```
Temporarily suspends a license for a specified duration. Only asset owner can suspend licenses.

### System Configuration

#### configure-enforcement-status
```clarity
(configure-enforcement-status (system-enabled bool))
```
Enables or disables the entire enforcement system. Administrator only.

#### adjust-violation-penalty
```clarity
(adjust-violation-penalty (penalty-amount uint))
```
Updates the standard penalty amount for violations. Administrator only. Maximum penalty is 10,000,000.

#### modify-suspension-threshold
```clarity
(modify-suspension-threshold (threshold-value uint))
```
Adjusts the violation count that triggers automatic account suspension. Administrator only. Must be between 1-100.

## Read-Only Functions

### Data Retrieval

- `fetch-asset-details`: Get complete asset information
- `fetch-template-configuration`: Retrieve license template details
- `fetch-license-details`: Get specific user license information
- `fetch-operation-authorization`: Check permission rules for operations
- `fetch-compliance-record`: View user compliance history
- `fetch-enforcement-log-entry`: Retrieve enforcement action details
- `fetch-usage-audit-record`: Access usage audit trail entries
- `fetch-enforcement-configuration`: Get current system configuration

### Authorization Verification

#### verify-complete-authorization
```clarity
(verify-complete-authorization 
  (asset-id uint) 
  (license-holder principal) 
  (template-id uint) 
  (operation-category uint))
```
Comprehensively checks if a user is authorized for a specific operation by validating:
- License is active and not expired
- User has remaining usage quota
- Account is not suspended
- Operation is permitted under license terms

## Error Codes

- `ERR-UNAUTHORIZED-ACCESS (u2000)`: Caller lacks required permissions
- `ERR-ASSET-NOT-FOUND (u2001)`: Asset or license does not exist
- `ERR-LICENSE-VALIDITY-EXPIRED (u2002)`: License has expired
- `ERR-PERMISSION-DENIED (u2003)`: Operation not permitted under license
- `ERR-PAYMENT-INSUFFICIENT (u2004)`: Insufficient payment provided
- `ERR-ACCOUNT-SUSPENDED (u2005)`: User account is suspended
- `ERR-INVALID-LICENSE-CATEGORY (u2006)`: Invalid license template
- `ERR-USAGE-QUOTA-EXCEEDED (u2007)`: Usage limit reached
- `ERR-GEOGRAPHIC-RESTRICTION (u2008)`: Access denied from location
- `ERR-INVALID-OPERATION (u2009)`: Invalid operation attempted
- `ERR-PENALTY-DUPLICATE (u2010)`: Penalty already applied
- `ERR-LICENSE-TERMINATED (u2011)`: License has been revoked
- `ERR-COMPLIANCE-BREACH (u2012)`: Compliance violation detected
- `ERR-INVALID-INPUT (u2013)`: Invalid input parameters