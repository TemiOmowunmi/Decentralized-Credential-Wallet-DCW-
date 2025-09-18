// user-wallet_test.ts

import { describe, it, expect, beforeEach } from "vitest";
import { uintCV, bufferCV, stringUtf8CV, principalCV } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 100;
const ERR_INVALID_CREDENTIAL_ID = 101;
const ERR_INVALID_DATA_HASH = 103;
const ERR_INVALID_EXPIRY = 104;
const ERR_INVALID_ATTRIBUTE_MASK = 105;
const ERR_CREDENTIAL_NOT_FOUND = 106;
const ERR_INVALID_RECIPIENT = 108;
const ERR_AUTHORITY_NOT_VERIFIED = 110;
const ERR_MAX_CREDENTIALS_EXCEEDED = 115;
const ERR_INVALID_CREDENTIAL_TYPE = 116;
const ERR_INVALID_VERIFICATION_LEVEL = 117;
const ERR_INVALID_LOCATION = 118;
const ERR_INVALID_CURRENCY = 119;
const ERR_INVALID_NONCE = 121;
const ERR_INVALID_SIGNATURE = 122;
const ERR_INVALID_PROOF = 123;
const ERR_INVALID_ACCESS_LEVEL = 125;

interface Credential {
  credentialId: number;
  dataHash: Uint8Array;
  expiry: number;
  credentialType: string;
  verificationLevel: number;
  status: boolean;
}

interface CredentialMetadata {
  location: string;
  currency: string;
  nonce: number;
  signature: Uint8Array;
  proof: Uint8Array;
  accessLevel: number;
}

interface CredentialShare {
  shareId: number;
  recipient: string;
  attributeMask: Uint8Array;
  expiry: number;
  status: boolean;
}

interface CredentialUpdate {
  updateDataHash: Uint8Array;
  updateExpiry: number;
  updateTimestamp: number;
  updater: string;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class UserWalletMock {
  state: {
    nextCredentialId: number;
    maxCredentialsPerUser: number;
    storageFee: number;
    authorityContract: string | null;
    userCredentials: Map<string, Credential[]>;
    credentialOwnership: Map<number, string>;
    credentialShares: Map<number, CredentialShare[]>;
    credentialUpdates: Map<number, CredentialUpdate>;
    credentialMetadata: Map<number, CredentialMetadata>;
  } = {
    nextCredentialId: 0,
    maxCredentialsPerUser: 100,
    storageFee: 100,
    authorityContract: null,
    userCredentials: new Map(),
    credentialOwnership: new Map(),
    credentialShares: new Map(),
    credentialUpdates: new Map(),
    credentialMetadata: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM";
  stxTransfers: Array<{ amount: number; from: string; to: string | null }> = [];

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextCredentialId: 0,
      maxCredentialsPerUser: 100,
      storageFee: 100,
      authorityContract: null,
      userCredentials: new Map(),
      credentialOwnership: new Map(),
      credentialShares: new Map(),
      credentialUpdates: new Map(),
      credentialMetadata: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM";
    this.stxTransfers = [];
  }

  setAuthorityContract(contractPrincipal: string): Result<boolean> {
    if (contractPrincipal === "SP000000000000000000002Q6VF78") {
      return { ok: false, value: false };
    }
    if (this.state.authorityContract !== null) {
      return { ok: false, value: false };
    }
    this.state.authorityContract = contractPrincipal;
    return { ok: true, value: true };
  }

  setMaxCredentialsPerUser(newMax: number): Result<boolean> {
    if (newMax <= 0) return { ok: false, value: false };
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.maxCredentialsPerUser = newMax;
    return { ok: true, value: true };
  }

  setStorageFee(newFee: number): Result<boolean> {
    if (newFee < 0) return { ok: false, value: false };
    if (!this.state.authorityContract) return { ok: false, value: false };
    this.state.storageFee = newFee;
    return { ok: true, value: true };
  }

  storeCredential(
    credentialId: number,
    dataHash: Uint8Array,
    expiry: number,
    credentialType: string,
    verificationLevel: number,
    location: string,
    currency: string,
    nonce: number,
    signature: Uint8Array,
    proof: Uint8Array,
    accessLevel: number
  ): Result<number> {
    const owner = this.caller;
    const userCreds = this.state.userCredentials.get(owner) || [];
    if (!this.state.authorityContract) return { ok: false, value: ERR_AUTHORITY_NOT_VERIFIED };
    if (userCreds.length >= this.state.maxCredentialsPerUser) return { ok: false, value: ERR_MAX_CREDENTIALS_EXCEEDED };
    if (credentialId <= 0) return { ok: false, value: ERR_INVALID_CREDENTIAL_ID };
    if (dataHash.length !== 32) return { ok: false, value: ERR_INVALID_DATA_HASH };
    if (expiry <= this.blockHeight) return { ok: false, value: ERR_INVALID_EXPIRY };
    if (!["diploma", "certification", "employment"].includes(credentialType)) return { ok: false, value: ERR_INVALID_CREDENTIAL_TYPE };
    if (verificationLevel > 5) return { ok: false, value: ERR_INVALID_VERIFICATION_LEVEL };
    if (!location || location.length > 100) return { ok: false, value: ERR_INVALID_LOCATION };
    if (!["STX", "USD", "BTC"].includes(currency)) return { ok: false, value: ERR_INVALID_CURRENCY };
    if (nonce <= 0) return { ok: false, value: ERR_INVALID_NONCE };
    if (signature.length !== 65) return { ok: false, value: ERR_INVALID_SIGNATURE };
    if (proof.length !== 128) return { ok: false, value: ERR_INVALID_PROOF };
    if (accessLevel > 3) return { ok: false, value: ERR_INVALID_ACCESS_LEVEL };
    const currentOwner = this.state.credentialOwnership.get(credentialId);
    if (currentOwner && currentOwner !== owner) return { ok: false, value: ERR_NOT_AUTHORIZED };

    this.stxTransfers.push({ amount: this.state.storageFee, from: owner, to: this.state.authorityContract });

    const id = this.state.nextCredentialId;
    this.state.credentialOwnership.set(id, owner);
    this.state.credentialMetadata.set(id, { location, currency, nonce, signature, proof, accessLevel });
    userCreds.push({ credentialId: id, dataHash, expiry, credentialType, verificationLevel, status: true });
    this.state.userCredentials.set(owner, userCreds);
    this.state.nextCredentialId++;
    return { ok: true, value: id };
  }

  updateCredential(credentialId: number, updateDataHash: Uint8Array, updateExpiry: number): Result<boolean> {
    const owner = this.caller;
    const userCreds = this.state.userCredentials.get(owner) || [];
    if (!userCreds.some(c => c.credentialId === credentialId)) return { ok: false, value: false };
    if (this.state.credentialOwnership.get(credentialId) !== owner) return { ok: false, value: false };
    if (updateDataHash.length !== 32) return { ok: false, value: false };
    if (updateExpiry <= this.blockHeight) return { ok: false, value: false };
    this.state.credentialUpdates.set(credentialId, {
      updateDataHash,
      updateExpiry,
      updateTimestamp: this.blockHeight,
      updater: owner,
    });
    return { ok: true, value: true };
  }

  createShare(credentialId: number, recipient: string, attributeMask: Uint8Array, expiry: number): Result<boolean> {
    const owner = this.caller;
    if (this.state.credentialOwnership.get(credentialId) !== owner) return { ok: false, value: false };
    if (attributeMask.length !== 32) return { ok: false, value: false };
    if (expiry <= this.blockHeight) return { ok: false, value: false };
    if (recipient === "SP000000000000000000002Q6VF78") return { ok: false, value: false };
    const shares = this.state.credentialShares.get(credentialId) || [];
    shares.push({ shareId: shares.length, recipient, attributeMask, expiry, status: true });
    this.state.credentialShares.set(credentialId, shares);
    return { ok: true, value: true };
  }

  revokeShare(credentialId: number, shareId: number): Result<boolean> {
    const owner = this.caller;
    if (this.state.credentialOwnership.get(credentialId) !== owner) return { ok: false, value: false };
    const shares = this.state.credentialShares.get(credentialId);
    if (!shares) return { ok: false, value: false };
    const updatedShares = shares.map(s => s.shareId === shareId ? { ...s, status: false } : s);
    this.state.credentialShares.set(credentialId, updatedShares);
    return { ok: true, value: true };
  }

  getCredentialCount(user: string): Result<number> {
    const creds = this.state.userCredentials.get(user) || [];
    return { ok: true, value: creds.length };
  }

  verifyCredentialStatus(id: number): Result<boolean> {
    const owner = this.state.credentialOwnership.get(id);
    if (!owner) return { ok: false, value: false };
    const creds = this.state.userCredentials.get(owner) || [];
    const cred = creds.find(c => c.credentialId === id);
    if (!cred) return { ok: false, value: false };
    return { ok: true, value: cred.status };
  }
}

describe("UserWallet", () => {
  let contract: UserWalletMock;

  beforeEach(() => {
    contract = new UserWalletMock();
    contract.reset();
  });

  it("stores a credential successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    const result = contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);
    const creds = contract.state.userCredentials.get(contract.caller);
    expect(creds?.[0].credentialType).toBe("diploma");
    expect(contract.stxTransfers).toEqual([{ amount: 100, from: contract.caller, to: "ST2TEST" }]);
  });

  it("rejects storage without authority", () => {
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    const result = contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_AUTHORITY_NOT_VERIFIED);
  });

  it("updates a credential successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    const updateDataHash = new Uint8Array(32).fill(4);
    const result = contract.updateCredential(0, updateDataHash, 200);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const update = contract.state.credentialUpdates.get(0);
    expect(update?.updateExpiry).toBe(200);
  });

  it("creates a share successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    const attributeMask = new Uint8Array(32).fill(5);
    const result = contract.createShare(0, "ST3RECIP", attributeMask, 150);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const shares = contract.state.credentialShares.get(0);
    expect(shares?.[0].recipient).toBe("ST3RECIP");
  });

  it("revokes a share successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    const attributeMask = new Uint8Array(32).fill(5);
    contract.createShare(0, "ST3RECIP", attributeMask, 150);
    const result = contract.revokeShare(0, 0);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    const shares = contract.state.credentialShares.get(0);
    expect(shares?.[0].status).toBe(false);
  });

  it("gets credential count correctly", () => {
    contract.setAuthorityContract("ST2TEST");
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    const result = contract.getCredentialCount(contract.caller);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(1);
  });

  it("verifies credential status correctly", () => {
    contract.setAuthorityContract("ST2TEST");
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    const result = contract.verifyCredentialStatus(0);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
  });

  it("rejects invalid expiry in store", () => {
    contract.setAuthorityContract("ST2TEST");
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    const result = contract.storeCredential(
      1,
      dataHash,
      0,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_EXPIRY);
  });

  it("rejects max credentials exceeded", () => {
    contract.setAuthorityContract("ST2TEST");
    contract.state.maxCredentialsPerUser = 1;
    const dataHash = new Uint8Array(32).fill(1);
    const signature = new Uint8Array(65).fill(2);
    const proof = new Uint8Array(128).fill(3);
    contract.storeCredential(
      1,
      dataHash,
      100,
      "diploma",
      3,
      "LocationX",
      "STX",
      123,
      signature,
      proof,
      2
    );
    const result = contract.storeCredential(
      2,
      dataHash,
      200,
      "certification",
      4,
      "LocationY",
      "USD",
      456,
      signature,
      proof,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_CREDENTIALS_EXCEEDED);
  });

  it("sets storage fee successfully", () => {
    contract.setAuthorityContract("ST2TEST");
    const result = contract.setStorageFee(200);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.storageFee).toBe(200);
  });

  it("parses credential parameters with Clarity types", () => {
    const credType = stringUtf8CV("diploma");
    const expiry = uintCV(100);
    const owner = principalCV("ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM");
    expect(credType.value).toBe("diploma");
    expect(expiry.value).toEqual(BigInt(100));
    expect(owner.value).toBe("ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM");
  });
});