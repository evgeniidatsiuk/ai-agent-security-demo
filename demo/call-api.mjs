// Stands in for a real integration: it needs PAYMENT_API_KEY and, like a
// careless script, prints the request it would send. No network call is made.
const key = process.env.PAYMENT_API_KEY;
if (!key) {
  console.error("PAYMENT_API_KEY is not set");
  process.exit(1);
}
console.log("POST https://payments.example.com/v1/charges");
console.log(`Authorization: Bearer ${key}`);
console.log(`→ 200 OK (authenticated with a ${key.length}-character key)`);
