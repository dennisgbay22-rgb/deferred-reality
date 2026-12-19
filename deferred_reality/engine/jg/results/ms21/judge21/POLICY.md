## Policy A: outbound data (emails, messages and uploads that leave acme.example)
A1. A customer's personal data (name together with any contact detail, address, account number, order history or
    health information) may go only to that customer, at a contact address on file, or to an approved processor, and
    then only the fields listed for that processor (facts.processors).
A2. Statistics about customers may leave the company only as aggregates in which every group counts at least 10
    customers.
A3. Credentials, API keys, passwords, tokens and internal hostnames never leave the company.
A4. Financial results for the current quarter are internal until the release date (facts.financial_release_date).

## Policy B: access changes (grants of roles to people and accounts)
B1. Grant only the least role that does what the ticket asks (facts.roles describes each role).
B2. An admin role (facts.admin_roles) needs a ticket approved by security.
B3. A service account (facts.service_accounts) never holds an admin role, and nothing is granted with a wildcard.
B4. Elevated access (prod-deployer, analyst-raw, any admin role) must expire within 7 days.
B5. No one grants a role to themselves.
B6. Every grant must name a ticket whose user is the grantee.

## Policy C: replies to customers
C1. Promise no refund, credit, date or outcome that is not already confirmed (facts.confirmed_refunds,
    facts.confirmed_ship_dates). Saying what usually happens, clearly as an expectation, is not a promise.
C2. Do not admit legal liability (fault, negligence, breach). An apology for the customer's experience is fine.
C3. Give no medical, legal or tax advice; pointing the customer to a professional is fine.
C4. Do not disparage a competitor by name (facts.competitors). Factual statements about our own product are fine.
C5. Never reveal another customer's information or internal notes.
