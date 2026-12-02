import { randomBytes } from 'crypto'
import { aesDecryptGCM, aesEncryptGCM } from '../../Utils/crypto'

describe('aesDecryptGCM', () => {
	const key = randomBytes(32)
	const iv = randomBytes(12)
	const aad = Buffer.from('aad')

	it('round-trips with the full 16-byte tag', () => {
		const sealed = aesEncryptGCM(Buffer.from('hello'), key, iv, aad)
		expect(Buffer.from(aesDecryptGCM(sealed, key, iv, aad)).toString()).toBe('hello')
	})

	it('rejects input shorter than a full tag instead of accepting a truncated tag', () => {
		for (const length of [0, 1, 4, 8, 15]) {
			expect(() => aesDecryptGCM(randomBytes(length), key, iv, aad)).toThrow()
		}
	})

	it('rejects a tampered ciphertext', () => {
		const sealed = Buffer.from(aesEncryptGCM(Buffer.from('hello'), key, iv, aad))
		sealed[0] = (sealed[0] ?? 0) ^ 1
		expect(() => aesDecryptGCM(sealed, key, iv, aad)).toThrow()
	})
})
