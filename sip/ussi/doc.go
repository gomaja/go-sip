// Package ussi encodes USSD using IMS payloads and attaches them to SIP messages
// according to 3GPP TS 24.390 Release 19, especially §5.1.3.4.
//
// Request builders create payload-bearing requests. The caller supplies dialog,
// routing and transaction headers through sip and the dialog APIs.
package ussi
