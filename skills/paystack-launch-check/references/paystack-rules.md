# Paystack rules this check relies on

Checked against Paystack's documentation on 23 December 2026. Paystack can change these, so open the linked page when a finding depends on one.

## Amounts
- Send amounts in the currency's subunit: multiply by 100. ₦5,000 is `500000`. XOF has no subunit but is still multiplied by 100. Fractions are ignored. ([API reference](https://paystack.com/docs/api/))
- Start transactions from the backend, so the customer cannot change the details. ([Accept payments](https://paystack.com/docs/payments/accept-payments/))

## Confirming a payment
- Check `data.status`. The top-level `status` only says whether the API call worked. ([Verify payments](https://paystack.com/docs/payments/verify-payments/))
- Confirm status and amount before delivering. A visit to the callback URL is not proof of payment. ([Accept payments](https://paystack.com/docs/payments/accept-payments/))
- Confirm value has not already been delivered for that transaction. ([Verify payments](https://paystack.com/docs/payments/verify-payments/))
- Comparing currency and binding the reference to the order are good practice added by this skill, not quoted Paystack requirements.

## Keys
- `pk_` is public. `sk_` (secret), `rk_` (restricted) and `whsec_` (webhook signing secret) belong on the server only. ([API keys](https://paystack.com/docs/developer-tools/api-keys/))

## Webhook signatures
([Webhooks](https://paystack.com/docs/payments/webhooks/))

| | Current | Deprecated |
|---|---|---|
| Header | `Paystack-Signature` | `x-paystack-signature` |
| Format | `t=<unix seconds>,v1=<key id>:<hex>` | `<hex>` |
| Signed data | `t`, then `.`, then the raw body | the raw body |
| HMAC SHA512 key | the full `whsec_` secret, prefix included | the secret key |
| Replay limit | reject if `t` is over 300 seconds away | none |

- There can be more than one `v1` while a secret is being rotated. Accept the event if any matches.
- Hash the exact bytes received, before JSON parsing.
- Safe order for moving over: create the signing secret, deploy support for the new header, confirm real events carry it and pass, and only then delete the secret key. Deleting it early stops webhooks.

## Delivery and retries
- Return `200` to accept an event.
- Live: retries every 3 minutes for the first 4 tries, then hourly for 72 hours. Test: hourly for 10 hours.
- Handlers must ignore events they have already processed.

## Scanner rules

| Rule | Looks for |
|---|---|
| PS01 | Secret key or signing secret written into a file |
| PS02 | Secret in an environment variable that ships to the browser |
| PS03 | Browser code calling the Paystack API |
| PS04 | `charge.success` handled with no signature check |
| PS05 | Signature computed over re-serialised JSON, or a fallback that might be |
| PS06 | A file that reads only the deprecated signature header |
| PS07 | No constant-time signature comparison |
| PS08 | No amount comparison |
| PS09 | No currency comparison |
| PS10 | No sign of duplicate protection |
| PS11 | A payment confirmed without checking for `success` |
| PS12 | Amount taken from the request |
| PS13 | No sign of conversion to the subunit |
| PS14 | A webhook that answers 200 after an error |
