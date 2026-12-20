"use strict";

const { expect } = require("chai");
const Zip = require("../adm-zip");
const pth = require("path");
const fs = require("fs");
const os = require("os");
const rimraf = require("rimraf");

// Regression tests for CVE-2026-76845 (symlink attack):
// sanitize() only checks that the textual entry path stays below the target
// folder. When the target folder already contains a symlink (or a Windows
// junction) pointing outside of it, writing an entry through that link used to
// create or overwrite files outside of the extraction root.

const isWin = process.platform === "win32";

// Create a symlink, returning false when the platform/user is not allowed to
// (e.g. Windows without the symlink privilege), so the test can be skipped.
function trySymlink(target, linkPath, isDir) {
    try {
        // junctions do not need any privilege on Windows (absolute target only)
        fs.symlinkSync(target, linkPath, isDir ? (isWin ? "junction" : "dir") : "file");
        return true;
    } catch (e) {
        if (e && (e.code === "EPERM" || e.code === "EACCES" || e.code === "ENOSYS" || e.code === "UNKNOWN")) {
            return false;
        }
        throw e;
    }
}

describe("CVE-2026-76845: extraction must not follow pre-existing symlinks", () => {
    let base, target, outside;

    beforeEach(() => {
        base = fs.mkdtempSync(pth.join(os.tmpdir(), "adm-zip-symlink-"));
        target = pth.join(base, "target");
        outside = pth.join(base, "outside");
        fs.mkdirSync(target);
        fs.mkdirSync(outside);
    });

    afterEach(() => {
        // remove links first so cleanup can never walk through them
        for (const name of ["link", "a.txt"]) {
            try {
                fs.unlinkSync(pth.join(target, name));
            } catch (e) {
                // ignore: not created by this test
            }
        }
        rimraf.sync(base);
    });

    function linkDirOrSkip(ctx) {
        if (!trySymlink(outside, pth.join(target, "link"), true)) ctx.skip();
    }

    function outsideEntries() {
        return fs.readdirSync(outside);
    }

    it("extractAllTo rejects a file written through a directory symlink", function () {
        linkDirOrSkip(this);
        const zip = new Zip();
        zip.addFile("link/evil.txt", Buffer.from("pwned"));

        expect(() => new Zip(zip.toBuffer()).extractAllTo(target, true)).to.throw(/file in the way/);
        expect(outsideEntries()).to.deep.equal([]);
    });

    it("extractAllTo rejects a directory created through a directory symlink", function () {
        linkDirOrSkip(this);
        const zip = new Zip();
        zip.addFile("link/sub/", null);

        expect(() => new Zip(zip.toBuffer()).extractAllTo(target, true)).to.throw(/file in the way/);
        expect(outsideEntries()).to.deep.equal([]);
    });

    it("extractAllTo does not overwrite the target of a file symlink", function () {
        const victim = pth.join(outside, "victim.txt");
        fs.writeFileSync(victim, "original");
        if (!trySymlink(victim, pth.join(target, "a.txt"), false)) this.skip();

        const zip = new Zip();
        zip.addFile("a.txt", Buffer.from("pwned"));

        expect(() => new Zip(zip.toBuffer()).extractAllTo(target, true)).to.throw(/file in the way/);
        expect(fs.readFileSync(victim, "utf8")).to.equal("original");
    });

    it("extractAllTo does not create the target of a dangling file symlink", function () {
        const victim = pth.join(outside, "created.txt");
        if (!trySymlink(victim, pth.join(target, "a.txt"), false)) this.skip();

        const zip = new Zip();
        zip.addFile("a.txt", Buffer.from("pwned"));

        expect(() => new Zip(zip.toBuffer()).extractAllTo(target, false)).to.throw(/file in the way/);
        expect(fs.existsSync(victim)).to.equal(false);
    });

    it("extractEntryTo rejects a single file written through a directory symlink", function () {
        linkDirOrSkip(this);
        const zip = new Zip();
        zip.addFile("link/evil.txt", Buffer.from("pwned"));

        const extract = new Zip(zip.toBuffer());
        expect(() => extract.extractEntryTo("link/evil.txt", target, true, true)).to.throw(/file in the way/);
        expect(outsideEntries()).to.deep.equal([]);
    });

    it("extractEntryTo rejects directory children written through a directory symlink", function () {
        linkDirOrSkip(this);
        const zip = new Zip();
        zip.addFile("link/", null);
        zip.addFile("link/evil.txt", Buffer.from("pwned"));

        const extract = new Zip(zip.toBuffer());
        expect(() => extract.extractEntryTo("link/", target, true, true)).to.throw(/file in the way/);
        expect(outsideEntries()).to.deep.equal([]);
    });

    it("extractAllToAsync rejects a file written through a directory symlink", function () {
        linkDirOrSkip(this);
        const zip = new Zip();
        zip.addFile("link/evil.txt", Buffer.from("pwned"));

        return new Zip(zip.toBuffer()).extractAllToAsync(target, true).then(
            () => {
                throw new Error("extraction through a symlink should have failed");
            },
            (err) => {
                expect(err).to.be.an("error");
                expect(err.message).to.match(/file in the way/);
                expect(outsideEntries()).to.deep.equal([]);
            }
        );
    });

    it("extractAllToAsync rejects a directory created through a directory symlink", function () {
        linkDirOrSkip(this);
        const zip = new Zip();
        zip.addFile("link/sub/", null);

        return new Zip(zip.toBuffer()).extractAllToAsync(target, true).then(
            () => {
                throw new Error("extraction through a symlink should have failed");
            },
            (err) => {
                expect(err).to.be.an("error");
                expect(outsideEntries()).to.deep.equal([]);
            }
        );
    });

    it("still extracts into a target folder that is itself reached through a symlink", function () {
        const realRoot = pth.join(base, "real");
        fs.mkdirSync(realRoot);
        const rootLink = pth.join(base, "rootlink");
        if (!trySymlink(realRoot, rootLink, true)) this.skip();

        const zip = new Zip();
        zip.addFile("dir/", null);
        zip.addFile("dir/file.txt", Buffer.from("content"));
        zip.addFile("top.txt", Buffer.from("top"));

        try {
            new Zip(zip.toBuffer()).extractAllTo(rootLink, true);
            expect(fs.readFileSync(pth.join(realRoot, "dir", "file.txt"), "utf8")).to.equal("content");
            expect(fs.readFileSync(pth.join(realRoot, "top.txt"), "utf8")).to.equal("top");
        } finally {
            fs.unlinkSync(rootLink);
        }
    });
});
