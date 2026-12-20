"use strict";
const { expect } = require("chai");
const zlib = require("zlib");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../../adm-zip");
const Inflater = require("../../methods/inflater");
const Constants = require("../../util/constants");

const MAX_OUTPUT_EXCEEDED = "exceeds the declared uncompressed size";

describe("method - inflater", () => {
    // 1 MiB of highly compressible data, deflates to about 1 KiB
    const payload = Buffer.alloc(1024 * 1024, "a");
    const deflated = zlib.deflateRawSync(payload);

    describe("inflateAsync", () => {
        it("inflates data matching the declared size", (done) => {
            new Inflater(deflated, payload.length).inflateAsync((data, err) => {
                expect(err).to.be.undefined;
                expect(data.equals(payload)).to.be.true;
                done();
            });
        });

        it("fails when the output exceeds the declared size (GHSA-c6fg-446q-cg94)", (done) => {
            new Inflater(deflated, 1).inflateAsync((data, err) => {
                expect(err).to.be.an("error");
                expect(err.message).to.contain(MAX_OUTPUT_EXCEEDED);
                expect(data).to.have.lengthOf(0);
                done();
            });
        });

        it("fails when a non-empty stream declares a size of 0", (done) => {
            new Inflater(deflated, 0).inflateAsync((data, err) => {
                expect(err).to.be.an("error");
                expect(err.message).to.contain(MAX_OUTPUT_EXCEEDED);
                expect(data).to.have.lengthOf(0);
                done();
            });
        });

        it("inflates a genuinely empty stream declaring a size of 0", (done) => {
            new Inflater(zlib.deflateRawSync(Buffer.alloc(0)), 0).inflateAsync((data, err) => {
                expect(err).to.be.undefined;
                expect(data).to.have.lengthOf(0);
                done();
            });
        });

        it("reports malformed data through the callback", (done) => {
            new Inflater(Buffer.from([0xff, 0xff, 0xff, 0xff]), 4).inflateAsync((data, err) => {
                expect(err).to.be.an("error");
                expect(data).to.have.lengthOf(0);
                done();
            });
        });
    });

    describe("inflate", () => {
        it("inflates data matching the declared size", () => {
            expect(new Inflater(deflated, payload.length).inflate().equals(payload)).to.be.true;
        });

        it("inflates a genuinely empty stream declaring a size of 0", () => {
            expect(new Inflater(zlib.deflateRawSync(Buffer.alloc(0)), 0).inflate()).to.have.lengthOf(0);
        });

        it("fails when the output exceeds the declared size", () => {
            expect(() => new Inflater(deflated, 1).inflate()).to.throw();
        });
    });
});

describe("zipEntry - declared uncompressed size is enforced (GHSA-c6fg-446q-cg94)", () => {
    const entryName = "bomb.txt";
    const payload = Buffer.alloc(1024 * 1024, "a");
    const destination = pth.join(os.tmpdir(), "adm-zip-inflater-" + process.pid);

    // build an archive whose single entry lies about its uncompressed size in
    // both the local and the central directory header
    function tamperedZip(declaredSize) {
        const zip = new Zip();
        zip.addFile(entryName, payload);
        const buffer = zip.toBuffer();

        const loc = 0;
        expect(buffer.readUInt32LE(loc)).to.equal(Constants.LOCSIG);
        buffer.writeUInt32LE(declaredSize, loc + Constants.LOCLEN);

        const end = buffer.length - Constants.ENDHDR;
        expect(buffer.readUInt32LE(end)).to.equal(Constants.ENDSIG);
        const cen = buffer.readUInt32LE(end + Constants.ENDOFF);
        expect(buffer.readUInt32LE(cen)).to.equal(Constants.CENSIG);
        buffer.writeUInt32LE(declaredSize, cen + Constants.CENLEN);

        const tampered = new Zip(buffer);
        const entry = tampered.getEntry(entryName);
        expect(entry.header.size).to.equal(declaredSize);
        expect(entry.header.method).to.equal(Constants.DEFLATED);
        return tampered;
    }

    afterEach((done) => rimraf(destination, done));

    it("entry matching its declared size still decompresses with getDataAsync()", (done) => {
        const zip = tamperedZip(payload.length);
        zip.getEntry(entryName).getDataAsync((data, err) => {
            expect(err).to.be.undefined;
            expect(data.equals(payload)).to.be.true;
            done();
        });
    });

    it("getData() rejects an entry larger than its declared size", () => {
        const zip = tamperedZip(1);
        expect(() => zip.getEntry(entryName).getData()).to.throw();
    });

    it("getDataAsync() rejects an entry larger than its declared size", (done) => {
        const zip = tamperedZip(1);
        zip.getEntry(entryName).getDataAsync((data, err) => {
            expect(err).to.be.an("error");
            expect(err.message).to.contain(MAX_OUTPUT_EXCEEDED);
            expect(data).to.have.lengthOf(0);
            done();
        });
    });

    it("getDataAsync() rejects a non-empty entry declaring a size of 0", (done) => {
        const zip = tamperedZip(0);
        zip.getEntry(entryName).getDataAsync((data, err) => {
            expect(err).to.be.an("error");
            expect(err.message).to.contain(MAX_OUTPUT_EXCEEDED);
            expect(data).to.have.lengthOf(0);
            done();
        });
    });

    it("readFileAsync() rejects an entry larger than its declared size", (done) => {
        const zip = tamperedZip(1);
        zip.readFileAsync(entryName, (data, err) => {
            expect(err).to.be.an("error");
            expect(err.message).to.contain(MAX_OUTPUT_EXCEEDED);
            expect(data).to.have.lengthOf(0);
            done();
        });
    });

    it("readAsTextAsync() rejects an entry larger than its declared size", (done) => {
        const zip = tamperedZip(1);
        zip.readAsTextAsync(entryName, (data, err) => {
            expect(err).to.be.an("error");
            expect(err.message).to.contain(MAX_OUTPUT_EXCEEDED);
            expect(data).to.have.lengthOf(0);
            done();
        });
    });

    it("extractAllToAsync() rejects an entry larger than its declared size", (done) => {
        const zip = tamperedZip(1);
        zip.extractAllToAsync(destination, true, false, (err) => {
            expect(err).to.be.an("error");
            expect(err.message).to.contain(MAX_OUTPUT_EXCEEDED);
            expect(fs.existsSync(pth.join(destination, entryName))).to.be.false;
            done();
        });
    });
});
