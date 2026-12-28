import * as chai from 'chai';
import { Address4 } from '../src/ipv4';
import { Address6 } from '../src/ipv6';
import { v6 } from '../src/ip-address';
import { AddressError } from '../src/address-error';

const { expect } = chai;
const should = chai.should();

// A convenience function to convert a list of IPv6 address notations
// to Address6 instances
function notationsToAddresseses(notations: string[]): Address6[] {
  return notations.map((notation) => new Address6(notation));
}

describe('v6', () => {
  describe('An invalid address', () => {
    it('is invalid', () => {
      should.Throw(() => new Address6('a:abcde::'));
      should.equal(Address6.isValid('a:abcde::'), false);
    });
  });

  describe('input length', () => {
    // Six four-digit groups, six colons, and a dotted quad: the longest
    // well-formed address is 45 characters, and CPython's ipaddress module
    // draws the same line. Anything longer is rejected before the parser
    // builds a diagnostic, since the bad-character diagnostic wraps every
    // offending character in a span and an unbounded input made that
    // allocation unbounded too.
    const longest = 'ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255';

    it('accepts the longest well-formed address, with a suffix and a zone', () => {
      longest.length.should.equal(45);

      should.equal(Address6.isValid(longest), true);
      should.equal(Address6.isValid(`${longest}/128`), true);
      should.equal(Address6.isValid(`${longest}%eth0`), true);
      should.equal(Address6.isValid(`${longest}/128%eth0`), true);
      should.equal(Address6.isValid(`2001:db8::1%${'x'.repeat(100)}`), true);
    });

    it('takes a zone from the first % and rejects a line terminator in it', () => {
      new Address6('fe80::1%a%b').zone.should.equal('%a%b');
      new Address6('fe80::1%').zone.should.equal('%');

      for (const terminator of [
        '\n',
        '\r',
        String.fromCharCode(0x2028),
        String.fromCharCode(0x2029),
      ]) {
        should.equal(Address6.isValid(`fe80::1%eth0${terminator}`), false);
        should.equal(Address6.isValid(`fe80::1%a${terminator}b%c`), false);
      }
    });

    it('rejects a longer address without building a diagnostic', () => {
      const inputs = [
        'f'.repeat(46),
        `${'f'.repeat(46)}/64`,
        '!'.repeat(1 << 20),
        // A line terminator keeps a `%` from starting a zone, so every one of
        // these is a candidate zone start that fails.
        `${'%'.repeat(1 << 17)}\n`,
      ];

      for (const input of inputs) {
        should.equal(Address6.isValid(input), false);
        should.Throw(() => new Address6(input), AddressError, /at most 45 characters/);

        try {
          // eslint-disable-next-line no-new
          new Address6(input);
        } catch (e) {
          should.equal((e as AddressError).parseMessage, undefined);
          (e as AddressError).message.length.should.be.below(100);
        }
      }
    });
  });

  describe('a fully ellided /0 address', () => {
    const topic = new Address6('::/0');

    it('gets the correct reverse from', () => {
      topic.reverseForm({ omitSuffix: true }).should.equal('');
      topic.reverseForm().should.equal('ip6.arpa.');
    });
  });

  describe('A link local address', () => {
    const topic = new Address6('fe80::baf6:b1ff:fe15:4885');

    it('gets the correct type', () => {
      topic.getType().should.equal('Link-local unicast');

      topic.isTeredo().should.equal(false);
      topic.isLoopback().should.equal(false);
      topic.isMulticast().should.equal(false);
      topic.isLinkLocal().should.equal(true);
    });
  });

  describe('A correct address', () => {
    const topic = new Address6('a:b:c:d:e:f:0:1/64');

    it('contains no uppercase letters', () => {
      /[A-Z]/.test(topic.address).should.equal(false);
    });

    it('validates as correct', () => {
      topic.isCorrect().should.equal(true);

      should.equal(topic.correctForm(), 'a:b:c:d:e:f:0:1');
      should.equal(Address6.isValid('a:b:c:d:e:f:0:1'), true);
    });

    it('converts to and from a signed byte array', () => {
      const bytes = topic.toByteArray();
      const address = Address6.fromByteArray(bytes);

      address.correctForm().should.equal(topic.correctForm());
    });

    it('converts to and from an unsigned byte array', () => {
      const unsignedBytes = topic.toUnsignedByteArray();
      const address = Address6.fromUnsignedByteArray(unsignedBytes);

      address.correctForm().should.equal(topic.correctForm());
    });

    it('gets the correct type', () => {
      topic.getType().should.equal('Global unicast');

      topic.isTeredo().should.equal(false);
      topic.isLoopback().should.equal(false);
      topic.isMulticast().should.equal(false);
      topic.isLinkLocal().should.equal(false);
    });

    it('gets the correct reverse from', () => {
      topic.reverseForm({ omitSuffix: true }).should.equal('d.0.0.0.c.0.0.0.b.0.0.0.a.0.0.0');

      topic.reverseForm().should.equal('d.0.0.0.c.0.0.0.b.0.0.0.a.0.0.0.ip6.arpa.');
    });

    it('gets the correct scope', () => {
      topic.getScope().should.equal('Global');
    });

    it('gets the correct is6to4 information', () => {
      topic.is6to4().should.equal(false);
    });

    it('gets the correct microsoft transcription', () => {
      topic.microsoftTranscription().should.equal('a-b-c-d-e-f-0-1.ipv6-literal.net');
    });

    it('has correct bit information', () => {
      topic
        .getBitsPastSubnet()
        .should.equal('0000000000001110000000000000111100000000000000000000000000000001');

      topic.getBitsBase16(0, 64).should.equal('000a000b000c000d');

      topic.getBitsBase16(0, 128).should.equal('000a000b000c000d000e000f00000001');

      should.Throw(() => topic.getBitsBase16(0, 127));

      topic
        .binaryZeroPad()
        .should.equal(
          '0000000000001010000000000000101100000000000011000000000000001101' +
            '0000000000001110000000000000111100000000000000000000000000000001',
        );
    });
  });

  describe('An address with a subnet', () => {
    const topic = new Address6('ffff::/64');

    it('is contained by an identical address with an identical subnet', () => {
      const same = new Address6('ffff::/64');

      topic.isInSubnet(same).should.equal(true);
    });

    it('has a correct start address', () => {
      should.equal(topic.startAddress().correctForm(), 'ffff::');
    });

    it('has a correct start address hosts only', () => {
      should.equal(topic.startAddressExclusive().correctForm(), 'ffff::1');
    });

    it('has a correct end address', () => {
      should.equal(topic.endAddress().correctForm(), 'ffff::ffff:ffff:ffff:ffff');
    });

    it('has a correct end address hosts only', () => {
      should.equal(topic.endAddressExclusive().correctForm(), 'ffff::ffff:ffff:ffff:fffe');
    });

    it('calculates and formats the subnet size', () => {
      topic.possibleSubnets().should.equal('18,446,744,073,709,551,616');
      topic.possibleSubnets(128).should.equal('18,446,744,073,709,551,616');
      topic.possibleSubnets(96).should.equal('4,294,967,296');
      topic.possibleSubnets(65).should.equal('2');
      topic.possibleSubnets(64).should.equal('1');
      topic.possibleSubnets(63).should.equal('0');
      topic.possibleSubnets(0).should.equal('0');
    });
  });

  describe('Small subnets', () => {
    const topic = new Address6('ffff::/64');

    it('is contained by larger subnets', () => {
      for (let i = 63; i > 0; i--) {
        const larger = new Address6(`ffff::/${i}`);

        topic.isInSubnet(larger).should.equal(true);
      }
    });
  });

  describe('Large subnets', () => {
    const topic = new Address6('ffff::/8');

    it('is not contained by smaller subnets', () => {
      for (let i = 9; i <= 128; i++) {
        const smaller = new Address6(`ffff::/${i}`);

        topic.isInSubnet(smaller).should.equal(false);
      }
    });
  });

  describe('A canonical address', () => {
    const topic = new Address6('000a:0000:0000:0000:0000:0000:0000:000b');

    it('is 39 characters long', () => {
      should.equal(topic.address.length, 39);
    });

    it('validates as canonical', () => {
      topic.isCanonical().should.equal(true);

      should.equal(topic.canonicalForm(), '000a:0000:0000:0000:0000:0000:0000:000b');
    });
  });

  describe('A v4-in-v6 address', () => {
    const topic = new Address6('::192.168.0.1');

    it('is v4', () => {
      topic.is4().should.equal(true);
    });
  });

  describe('An address with a subnet', () => {
    const topic = new Address6('a:b::/48');

    it('parses the subnet', () => {
      should.equal(topic.subnet, '/48');
    });

    it('is in its own subnet', () => {
      topic.isInSubnet(new Address6('a:b::/48')).should.equal(true);
    });

    it('is not in another subnet', () => {
      topic.isInSubnet(new Address6('a:c::/48')).should.equal(false);
    });
  });

  describe('An address with a zone', () => {
    const topic = new Address6('a::b%abcdefg');

    it('parses the zone', () => {
      should.equal(topic.zone, '%abcdefg');
    });
  });

  describe('group() with a zone containing HTML characters', () => {
    const payload = 'fe80::1%<b>';
    const topic = new Address6(payload);

    it('stores the raw zone on the instance', () => {
      should.equal(topic.zone, '%<b>');
    });

    it('does not include the zone in the grouped HTML output', () => {
      const html = topic.group();
      html.should.not.include('<b>');
      html.should.not.include('%');
    });

    it('does not include the zone in the non-elided grouped HTML output', () => {
      const nonElided = new Address6('a:b:c:d:1:2:3:4%<b>');
      const html = nonElided.group();
      html.should.not.include('<b>');
      html.should.not.include('%');
    });

    it('does not emit the advisory proof-of-concept payload', () => {
      const html = new Address6('fe80::1%<img src=x onerror=alert(1)>').group();
      html.should.not.include('<img');
      html.should.not.include('onerror');
    });
  });

  describe('link() with options containing HTML characters', () => {
    const topic = new Address6('2001:db8::1');

    it('escapes the className', () => {
      const html = topic.link({ className: 'a"b' });
      html.should.include('class="a&quot;b"');
    });

    it('escapes the prefix', () => {
      const html = topic.link({ prefix: 'a"b' });
      html.should.include('href="a&quot;b');
    });

    it('does not let the className break out of the attribute', () => {
      const html = topic.link({ className: '"><script>alert(1)</script>' });
      html.should.not.include('<script>');
    });

    it('does not let the prefix break out of the attribute', () => {
      const html = topic.link({ prefix: '"><script>alert(1)</script>' });
      html.should.not.include('<script>');
    });

    it('does not let the className inject an event handler', () => {
      const html = topic.link({ className: '" onmouseover="alert(1)' });
      html.should.not.include('" onmouseover="');
    });
  });

  describe('parse4in6 leading-zero error', () => {
    it('highlights the offending IPv4 octet in parseMessage', () => {
      try {
        // eslint-disable-next-line no-new
        new Address6('::ffff:10.0.01.1');
        throw new Error('expected Address6 constructor to throw');
      } catch (e) {
        (e as any).parseMessage.should.include('<span class="parse-error">0</span>');
        (e as any).parseMessage.should.include('::ffff:');
      }
    });

    it('escapes HTML characters in the prefix', () => {
      try {
        // eslint-disable-next-line no-new
        new Address6('<b>:10.0.01.1');
        throw new Error('expected Address6 constructor to throw');
      } catch (e) {
        const parseMessage = (e as any).parseMessage;
        parseMessage.should.not.include('<b>');
        parseMessage.should.include('&lt;b&gt;');
      }
    });

    it('escapes the advisory proof-of-concept payload in the prefix', () => {
      try {
        // eslint-disable-next-line no-new
        new Address6('<img src=x onerror=alert(1)>:10.0.01.1');
        throw new Error('expected Address6 constructor to throw');
      } catch (e) {
        const parseMessage = (e as any).parseMessage;
        parseMessage.should.not.include('<img');
        parseMessage.should.include('&lt;img src=x onerror=alert(1)&gt;');
      }
    });
  });

  describe('A teredo address', () => {
    const topic = new Address6('2001:0000:ce49:7601:e866:efff:62c3:fffe');

    it('validates as Teredo', () => {
      topic.isTeredo().should.equal(true);
    });

    it('contains valid Teredo information', () => {
      const teredo = topic.inspectTeredo();

      should.equal(teredo.prefix, '2001:0000');
      should.equal(teredo.server4, '206.73.118.1');
      should.equal(teredo.flags, '1110100001100110');
      should.equal(teredo.udpPort, '4096');
      should.equal(teredo.client4, '157.60.0.1');
      should.equal(teredo.coneNat, true);

      should.equal(teredo.microsoft.reserved, true);
      should.equal(teredo.microsoft.universalLocal, false);
      should.equal(teredo.microsoft.groupIndividual, false);
      should.equal(teredo.microsoft.nonce, '2662');
    });
  });

  describe('A 6to4 address', () => {
    const topic = new Address6('2002:ce49:7601:1:2de:adff:febe:eeef');

    it('validates as 6to4', () => {
      topic.is6to4().should.equal(true);
    });

    it('contains valid 6to4 information', () => {
      const sixToFourProperties = topic.inspect6to4();

      should.equal(sixToFourProperties.prefix, '2002');
      should.equal(sixToFourProperties.gateway, '206.73.118.1');
    });
  });

  describe('A different notation of the same address', () => {
    const addresses = notationsToAddresseses([
      '2001:db8:0:0:1:0:0:1/128',
      '2001:db8:0:0:1:0:0:1/128%eth0',
      '2001:db8:0:0:1:0:0:1%eth0',
      '2001:db8:0:0:1:0:0:1',
      '2001:0db8:0:0:1:0:0:1',
      '2001:db8::1:0:0:1',
      '2001:db8::0:1:0:0:1',
      '2001:0db8::1:0:0:1',
      '2001:db8:0:0:1::1',
      '2001:db8:0000:0:1::1',
      '2001:DB8:0:0:1::1',
    ]);

    it('is parsed to the same result', () => {
      addresses.forEach((topic) => {
        should.equal(topic.correctForm(), '2001:db8::1:0:0:1');
        should.equal(topic.canonicalForm(), '2001:0db8:0000:0000:0001:0000:0000:0001');
        should.equal(topic.to4in6(), '2001:db8::1:0:0.0.0.1');
        should.equal(topic.decimal(), '08193:03512:00000:00000:00001:00000:00000:00001');
        should.equal(
          topic.binaryZeroPad(),
          '0010000000000001000011011011100000000000000000000000000000000000' +
            '0000000000000001000000000000000000000000000000000000000000000001',
        );
      });
    });
  });

  describe('to4in6', () => {
    it('should produce a valid 4in6 address', () => {
      const topic1 = new Address6('1:2:3:4:5:6:7:8');
      const topic2 = new Address6('1:2:3:4::7:8');

      topic1.to4in6().should.equal('1:2:3:4:5:6:0.7.0.8');
      topic2.to4in6().should.equal('1:2:3:4::0.7.0.8');
    });
  });

  describe('Address from an IPv4 address', () => {
    const obj = Address6.fromAddress4('192.168.0.1/30');

    it('should parse correctly', () => {
      expect(obj.correctForm()).to.equal('::ffff:c0a8:1');
      expect(obj.to4in6()).to.equal('::ffff:192.168.0.1');
      expect(obj.subnetMask).to.equal(126);
    });

    it('should generate a 6to4 address', () => {
      expect(obj.to6to4()?.correctForm()).to.equal('2002:c0a8:1::');
    });

    it('should generate a v4 address', () => {
      expect(obj.to4().correctForm()).to.equal('192.168.0.1');
    });
  });

  describe('Address given in ap6.arpa form', () => {
    const obj = Address6.fromArpa(
      'e.f.f.f.3.c.2.6.f.f.f.e.6.6.8.e.1.0.6.7.9.4.e.c.0.0.0.0.1.0.0.2.ip6.arpa.',
    );

    it('should return an Address6 object', () => {
      expect(obj instanceof Address6).to.equal(true);
    });

    it('should generate a valid v6 address', () => {
      expect(obj.correctForm()).to.equal('2001:0:ce49:7601:e866:efff:62c3:fffe');
    });

    it('should fail with an invalid ip6.arpa length', () => {
      should.Throw(() =>
        Address6.fromArpa('e.f.f.f.3.c.2.6.f.f.f.e.6.6.8.0.6.7.9.4.e.c.0.0.0.0.1.0.0.2.ip6.arpa.'),
      );
    });
  });

  describe('Address inside a URL or inside a URL with a port', () => {
    it('should work with a host address', () => {
      const obj = Address6.fromURL('2001:db8::5');

      expect(obj.address?.address).to.equal('2001:db8::5');
      expect(obj.port).to.equal(null);
    });

    it('should fail with an invalid URL', () => {
      const obj = Address6.fromURL('http://zombo/foo');

      expect(obj.error).to.equal('failed to parse address from URL');
      expect(obj.address).to.equal(null);
      expect(obj.port).to.equal(null);
    });

    it('should work with a basic URL', () => {
      const obj = Address6.fromURL('http://2001:db8::5/foo');

      expect(obj.address?.address).equal('2001:db8::5');
      expect(obj.port).to.equal(null);
    });

    it('should work with a basic URL enclosed in brackets', () => {
      const obj = Address6.fromURL('http://[2001:db8::5]/foo');

      expect(obj.address?.address).equal('2001:db8::5');
      expect(obj.port).to.equal(null);
    });

    it('should work with a URL with a port', () => {
      const obj = Address6.fromURL('http://[2001:db8::5]:80/foo');

      expect(obj.address?.address).to.equal('2001:db8::5');
      expect(obj.port).to.equal(80);
    });

    it('should work with a URL with a long port number', () => {
      const obj = Address6.fromURL('http://[2001:db8::5]:65536/foo');

      expect(obj.address?.address).to.equal('2001:db8::5');
      expect(obj.port).to.equal(65536);
    });

    it('should work with a address with a port', () => {
      const obj = Address6.fromURL('[2001:db8::5]:80');

      expect(obj.address?.address).to.equal('2001:db8::5');
      expect(obj.port).to.equal(80);
    });

    it('should work with an address with a long port', () => {
      const obj = Address6.fromURL('[2001:db8::5]:65536');

      expect(obj.address?.address).to.equal('2001:db8::5');
      expect(obj.port).to.equal(65536);
    });

    it('should parse the address but fail with an invalid port', () => {
      const obj = Address6.fromURL('[2001:db8::5]:65537');

      expect(obj.address?.address).to.equal('2001:db8::5');
      expect(obj.port).to.equal(null);
    });

    it('should fail with an invalid address and not return a port', () => {
      const obj = Address6.fromURL('[2001:db8:z:5]:65536');

      expect(obj.error).to.equal('failed to parse address with port');
      expect(obj.port).to.equal(null);
    });

    it('should reject trailing junk in a bracketed URL (#158)', () => {
      const obj = Address6.fromURL('http://[1234:5678::abcdxyz]');

      expect(obj.error).to.equal('failed to parse address from URL');
      expect(obj.address).to.equal(null);
      expect(obj.port).to.equal(null);
    });

    it('should reject trailing junk in an unbracketed URL (#158)', () => {
      const obj = Address6.fromURL('http://1234:5678::abcdxyz');

      expect(obj.error).to.equal('failed to parse address from URL');
      expect(obj.address).to.equal(null);
      expect(obj.port).to.equal(null);
    });

    it('should reject trailing junk in a bracketed URL with a port', () => {
      const obj = Address6.fromURL('http://[1234:5678::abcdxyz]:80');

      expect(obj.error).to.equal('failed to parse address with port');
      expect(obj.address).to.equal(null);
      expect(obj.port).to.equal(null);
    });

    it('should accept v4-in-v6 addresses in URLs', () => {
      const obj = Address6.fromURL('http://[::ffff:192.168.1.1]/foo');

      expect(obj.address?.address).to.equal('::ffff:192.168.1.1');
      expect(obj.port).to.equal(null);
    });

    it('should accept v4-in-v6 addresses in URLs with a port', () => {
      const obj = Address6.fromURL('http://[::ffff:192.168.1.1]:8080/foo');

      expect(obj.address?.address).to.equal('::ffff:192.168.1.1');
      expect(obj.port).to.equal(8080);
    });
  });

  describe('An address from a BigInt', () => {
    const topic = Address6.fromBigInt(BigInt('51923840109643282840007714694758401'));

    it('should parse correctly', () => {
      should.equal(topic.correctForm(), 'a:b:c:d:e:f:0:1');
    });
  });

  describe('HTML helpers', () => {
    describe('href', () => {
      const topic = new Address6('2001:4860:4001:803::1011');

      it('should generate a URL correctly', () => {
        topic.href().should.equal('http://[2001:4860:4001:803::1011]/');
        topic.href(8080).should.equal('http://[2001:4860:4001:803::1011]:8080/');
      });
    });

    describe('link', () => {
      const topic = new Address6('2001:4860:4001:803::1011');

      it('should generate an anchor correctly', () => {
        topic
          .link()
          .should.equal(
            '<a href="/#address=2001:4860:4001:803::1011">2001:4860:4001:803::1011</a>',
          );

        topic
          .link({ className: 'highlight', prefix: '/?address=' })
          .should.equal(
            '<a href="/?address=2001:4860:4001:803::1011" ' +
              'class="highlight">2001:4860:4001:803::1011</a>',
          );
      });

      it('should generate a v4inv6 anchor correctly', () => {
        const topic4 = new Address6('::ffff:c0a8:1');

        topic4
          .link({ v4: true })
          .should.equal('<a href="/#address=::ffff:192.168.0.1">::ffff:192.168.0.1</a>');
      });
    });

    describe('group', () => {
      it('should group a fully ellided address', () => {
        const topic = new Address6('::');

        topic
          .group()
          .should.equal(
            ':<span class="hover-group group-0 group-1 group-2 ' +
              'group-3 group-4 group-5 group-6 group-7"></span>:',
          );
      });

      it('should group an address with no ellision', () => {
        const topic = new Address6('a:b:c:d:1:2:3:4');

        topic
          .group()
          .should.equal(
            '<span class="hover-group group-0">a</span>:' +
              '<span class="hover-group group-1">b</span>:' +
              '<span class="hover-group group-2">c</span>:' +
              '<span class="hover-group group-3">d</span>:' +
              '<span class="hover-group group-4">1</span>:' +
              '<span class="hover-group group-5">2</span>:' +
              '<span class="hover-group group-6">3</span>:' +
              '<span class="hover-group group-7">4</span>',
          );
      });

      it('should group an ellided address', () => {
        const topic = new Address6('2001:4860:4001:803::1011');

        topic
          .group()
          .should.equal(
            '<span class="hover-group group-0">2001</span>:' +
              '<span class="hover-group group-1">4860</span>:' +
              '<span class="hover-group group-2">4001</span>:' +
              '<span class="hover-group group-3">803</span>:' +
              '<span class="hover-group group-4 group-5 ' +
              'group-6"></span>:' +
              '<span class="hover-group group-7">1011</span>',
          );
      });

      it('should group an IPv4 address', () => {
        const topic = new Address6('::ffff:192.168.0.1');

        topic.is4().should.equal(true);

        topic
          .group()
          .should.equal(
            ':<span class="hover-group group-0 group-1 group-2 group-3 group-4"></span>' +
              ':<span class="hover-group group-5">ffff</span>:' +
              '<span class="hover-group group-v4 group-6">192.168</span>.<span class="hover-group group-v4 group-7">0.1</span>',
          );
      });

      it('should HTML-escape non-pass-through segments', () => {
        const topic = v6.helpers.simpleGroup('<b>bold</b>');

        topic[0].should.equal('<span class="hover-group group-0">&lt;b&gt;bold&lt;/b&gt;</span>');
      });
    });
  });

  describe('String helpers', () => {
    describe('spanLeadingZeroes', () => {
      it('should span leading zeroes', () => {
        const topic = v6.helpers.spanLeadingZeroes('0000:0000:4444:0001');

        topic.should.equal(
          '<span class="zero">0000</span>:' +
            '<span class="zero">0000</span>:4444:' +
            '<span class="zero">000</span>1',
        );
      });
    });

    describe('spanAll', () => {
      it('should HTML-escape characters in the class attribute', () => {
        const topic = v6.helpers.spanAll('"');

        topic.should.equal('<span class="digit value-&quot; position-0">&quot;</span>');
      });

      it('should span leading zeroes', () => {
        const topic = v6.helpers.spanAll('001100');

        topic.should.equal(
          '<span class="digit value-0 position-0">' +
            '<span class="zero">0</span></span>' +
            '<span class="digit value-0 position-1">' +
            '<span class="zero">0</span></span>' +
            '<span class="digit value-1 position-2">1</span>' +
            '<span class="digit value-1 position-3">1</span>' +
            '<span class="digit value-0 position-4">' +
            '<span class="zero">0</span></span>' +
            '<span class="digit value-0 position-5">' +
            '<span class="zero">0</span></span>',
        );
      });

      it('should span leading zeroes with offset', () => {
        const topic = v6.helpers.spanAll('001100', 1);

        topic.should.equal(
          '<span class="digit value-0 position-1">' +
            '<span class="zero">0</span></span>' +
            '<span class="digit value-0 position-2">' +
            '<span class="zero">0</span></span>' +
            '<span class="digit value-1 position-3">1</span>' +
            '<span class="digit value-1 position-4">1</span>' +
            '<span class="digit value-0 position-5">' +
            '<span class="zero">0</span></span>' +
            '<span class="digit value-0 position-6">' +
            '<span class="zero">0</span></span>',
        );
      });
    });
  });

  describe('an address with more than one subnet suffix', () => {
    // RE_SUBNET_STRING anchors on the end of the address, so it strips only
    // the trailing suffix. Anything left over is malformed and must be
    // rejected rather than parsed as an address group, which produced a NaN
    // group and a correctForm() of '::NaN'. Address4 already rejects the
    // equivalent '10.0.0.1/8/16'.
    const malformed = ['::/0/1', '::1/64/8', 'fe80::/10/64', '2001:db8::1/32/16'];

    it('is rejected by isValid', () => {
      malformed.forEach((notation) => {
        should.equal(Address6.isValid(notation), false, notation);
      });
    });

    it('throws from the constructor', () => {
      malformed.forEach((notation) => {
        should.Throw(() => new Address6(notation), AddressError, undefined, notation);
      });
    });

    it('never leaves NaN in a parsed group', () => {
      malformed.forEach((notation) => {
        try {
          const address = new Address6(notation);
          address.parsedAddress.forEach((group) => {
            should.equal(group.includes('NaN'), false, `${notation} -> ${group}`);
          });
          should.equal(address.correctForm().includes('NaN'), false, notation);
        } catch {
          // Throwing is the expected outcome.
        }
      });
    });

    it('still accepts a single suffix', () => {
      should.equal(new Address6('::/0').subnetMask, 0);
      should.equal(new Address6('::1/128').subnetMask, 128);
      should.equal(new Address6('fe80::/10').subnetMask, 10);
      should.equal(new Address6('fe80::1%eth0/64').subnetMask, 64);
    });
  });

  describe('a v4-in-v6 address with a zero-padded octet', () => {
    // The leading-zero rejection is checked before RE_ADDRESS runs, so the
    // notation keeps its own error rather than falling through as an
    // unrecognized group now that the v4 regex no longer matches it.
    const ambiguous = [
      '::ffff:012.0.0.1',
      '::ffff:010.0.0.1',
      '64:ff9b::012.0.0.1',
      '::ffff:127.0.0.01',
      '1111:2222:3333:4444:5555:6666:000.000.000.000',
    ];

    it('is rejected by isValid', () => {
      ambiguous.forEach((notation) => {
        should.equal(Address6.isValid(notation), false, notation);
      });
    });

    it('throws from the constructor', () => {
      ambiguous.forEach((notation) => {
        should.Throw(() => new Address6(notation), AddressError, undefined, notation);
      });
    });

    it('no longer lets an octal-ambiguous embedded host read as public', () => {
      // ::ffff:012.0.0.1 reaches 10.0.0.1, so a guard must not see it as
      // public -- and it can no longer be constructed at all.
      should.equal(Address6.isValid('::ffff:012.0.0.1'), false);
      should.equal(Address6.isValid('::ffff:10.0.0.1'), true);
    });

    it('still accepts unpadded embedded addresses', () => {
      ['::ffff:10.0.0.1', '::ffff:0.0.0.0', '::ffff:192.168.0.1', '64:ff9b::0.0.0.1'].forEach(
        (notation) => {
          should.equal(Address6.isValid(notation), true, notation);
        },
      );
    });
  });

  // Regression tests for GHSA-22jq-vg5j-6vgg: IPv4-mapped (`::ffff:0:0/96`) and
  // NAT64 well-known (`64:ff9b::/96`) addresses must be classified by the IPv4
  // address they embed, not by their IPv6 wrapper. Before the fix every literal
  // below read as "Global unicast" / non-internal, bypassing any guard built on
  // these checks.
  describe('embedded-IPv4 classification (GHSA-22jq-vg5j-6vgg)', () => {
    describe('embeddedIPv4', () => {
      it('returns the embedded address for IPv4-mapped and NAT64 well-known', () => {
        const cases: [string, string][] = [
          ['::ffff:127.0.0.1', '127.0.0.1'],
          ['::ffff:7f00:1', '127.0.0.1'],
          ['::ffff:10.0.0.1', '10.0.0.1'],
          ['::ffff:169.254.169.254', '169.254.169.254'],
          ['::ffff:a9fe:a9fe', '169.254.169.254'],
          ['64:ff9b::7f00:1', '127.0.0.1'],
          ['64:ff9b::a9fe:a9fe', '169.254.169.254'],
        ];

        cases.forEach(([notation, expected]) => {
          const embedded = new Address6(notation).embeddedIPv4();
          should.exist(embedded);
          should.equal((embedded as Address4).correctForm(), expected);
        });
      });

      it('returns null for addresses that embed no routable IPv4 address', () => {
        notationsToAddresseses([
          '::1',
          '::',
          '2001:db8::1',
          'fe80::1',
          'fc00::1',
          'ff02::1',
          '64:ff9b:1::1',
        ]).forEach((topic) => {
          should.equal(topic.embeddedIPv4(), null);
        });
      });
    });

    describe('isLoopback', () => {
      it('detects mapped/NAT64 loopback', () => {
        notationsToAddresseses([
          '::ffff:127.0.0.1',
          '::ffff:7f00:1',
          '::ffff:127.255.255.254',
          '64:ff9b::7f00:1',
        ]).forEach((topic) => {
          should.equal(topic.isLoopback(), true);
        });
      });

      it('still reports ::1 and rejects mapped public addresses', () => {
        should.equal(new Address6('::1').isLoopback(), true);
        should.equal(new Address6('::ffff:8.8.8.8').isLoopback(), false);
      });
    });

    describe('isLinkLocal', () => {
      it('detects mapped/NAT64 cloud-metadata link-local', () => {
        notationsToAddresseses([
          '::ffff:169.254.169.254',
          '::ffff:a9fe:a9fe',
          '64:ff9b::a9fe:a9fe',
        ]).forEach((topic) => {
          should.equal(topic.isLinkLocal(), true);
        });
      });

      it('still reports native fe80::/10 and rejects mapped public addresses', () => {
        should.equal(new Address6('fe80::1').isLinkLocal(), true);
        should.equal(new Address6('::ffff:8.8.8.8').isLinkLocal(), false);
      });

      // RFC 4291 §2.4 assigns the whole of fe80::/10 to link-local unicast, not
      // only the fe80::/64 that stateless autoconfiguration happens to land in.
      it('covers all of fe80::/10, not only fe80::/64', () => {
        notationsToAddresseses([
          'fe81::1',
          'fe8f::1',
          'fe90::1',
          'fea0::1',
          'febf::1',
          'febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
          'fe80:0:0:1::1',
          'fe80::1:0:0:0:1',
        ]).forEach((topic) => {
          should.equal(topic.isLinkLocal(), true, topic.address);
        });
      });

      it('rejects the neighbors of fe80::/10', () => {
        notationsToAddresseses(['fe7f::1', 'fec0::1', 'fc00::1', 'ff02::1']).forEach((topic) => {
          should.equal(topic.isLinkLocal(), false, topic.address);
        });
      });
    });

    describe('isMulticast', () => {
      it('detects mapped IPv4 multicast and rejects mapped unicast', () => {
        should.equal(new Address6('::ffff:224.0.0.1').isMulticast(), true);
        should.equal(new Address6('::ffff:8.8.8.8').isMulticast(), false);
      });
    });

    describe('getType', () => {
      it('labels IPv4-mapped addresses', () => {
        should.equal(new Address6('::ffff:127.0.0.1').getType(), 'IPv4-mapped');
        should.equal(new Address6('::ffff:8.8.8.8').getType(), 'IPv4-mapped');
      });
    });

    it('a README-style SSRF guard blocks every mapped/NAT64 internal target', () => {
      // Mirrors the guard from the advisory PoC. Ranges without a dedicated
      // Address6 classifier (RFC 1918 private, CGNAT, unspecified, broadcast)
      // are checked against the embedded IPv4 address.
      const internal4 = [
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '100.64.0.0/10',
        '0.0.0.0/32',
        '255.255.255.255/32',
      ].map((subnet) => new Address4(subnet));

      function isBlocked(host: string): boolean {
        let address: Address6;

        try {
          address = new Address6(host);
        } catch {
          return false;
        }

        if (address.isLoopback() || address.isLinkLocal() || address.isMulticast()) {
          return true;
        }

        const embedded = address.embeddedIPv4();

        return embedded !== null && internal4.some((subnet) => embedded.isInSubnet(subnet));
      }

      [
        '::ffff:127.0.0.1',
        '::ffff:7f00:1',
        '::ffff:10.0.0.1',
        '::ffff:172.16.5.5',
        '::ffff:192.168.1.1',
        '::ffff:169.254.169.254',
        '::ffff:a9fe:a9fe',
        '::ffff:100.64.0.1',
        '::ffff:0.0.0.0',
        '::ffff:255.255.255.255',
        '64:ff9b::7f00:1',
        '64:ff9b::a9fe:a9fe',
      ].forEach((host) => {
        should.equal(isBlocked(host), true, `expected ${host} to be blocked`);
      });

      // Genuinely public hosts still pass through.
      ['::ffff:8.8.8.8', '2001:4860:4860::8888'].forEach((host) => {
        should.equal(isBlocked(host), false, `expected ${host} to be allowed`);
      });
    });
  });

  describe('classification ignores the address own subnet mask', () => {
    // A classifier answers a question about the address, so a CIDR suffix on
    // the input must not change the answer. Suffixes shorter than the
    // reference range's prefix are the interesting case.
    type Predicate = 'isLoopback' | 'isLinkLocal' | 'isMulticast' | 'isTeredo' | 'is6to4';

    const cases: [string, Predicate][] = [
      ['::1', 'isLoopback'],
      ['fe80::1', 'isLinkLocal'],
      ['ff0e::1', 'isMulticast'],
      ['2001::1', 'isTeredo'],
      ['2002::1', 'is6to4'],
      // IPv4-mapped and NAT64 normalization (GHSA-22jq-vg5j-6vgg) must also
      // survive a suffix, otherwise that fix is trivially undone.
      ['::ffff:127.0.0.1', 'isLoopback'],
      ['::ffff:169.254.169.254', 'isLinkLocal'],
      ['::ffff:224.0.0.1', 'isMulticast'],
      ['64:ff9b::7f00:1', 'isLoopback'],
      ['64:ff9b::a9fe:a9fe', 'isLinkLocal'],
    ];

    it('classifies the host identically with and without a /0 suffix', () => {
      cases.forEach(([notation, method]) => {
        should.equal(new Address6(notation)[method](), true, `${notation} ${method}`);
        should.equal(new Address6(`${notation}/0`)[method](), true, `${notation}/0 ${method}`);
      });
    });

    it('classifies the host identically for every prefix length', () => {
      for (let prefix = 0; prefix <= 128; prefix++) {
        should.equal(new Address6(`::1/${prefix}`).isLoopback(), true, `::1/${prefix}`);
        should.equal(
          new Address6(`::ffff:127.0.0.1/${prefix}`).isLoopback(),
          true,
          `::ffff:127.0.0.1/${prefix}`,
        );
      }
    });

    it('reports getType by the host bits regardless of suffix', () => {
      should.equal(new Address6('::1/0').getType(), 'Loopback');
      should.equal(new Address6('fe80::1/0').getType(), 'Link-local unicast');
      should.equal(new Address6('::ffff:127.0.0.1/0').getType(), 'IPv4-mapped');
    });

    it('does not start misclassifying public addresses', () => {
      for (let prefix = 0; prefix <= 128; prefix++) {
        const address = new Address6(`2001:4860:4860::8888/${prefix}`);
        should.equal(address.isLoopback(), false, `/${prefix}`);
        should.equal(address.isLinkLocal(), false, `/${prefix}`);
        should.equal(address.isMulticast(), false, `/${prefix}`);
        should.equal(address.embeddedIPv4(), null, `/${prefix}`);
      }
    });
  });

  describe('isInSubnet retains subnet-containment semantics', () => {
    // isInSubnet answers "is my network inside yours", which is a different
    // question from classification and must keep rejecting wider networks.
    it('reports a wider network as not contained in a narrower one', () => {
      should.equal(new Address6('::1/0').isInSubnet(new Address6('::1/128')), false);
      should.equal(new Address6('fc00::/7').isInSubnet(new Address6('fc00::/16')), false);
    });

    it('still reports genuine containment', () => {
      should.equal(new Address6('fc00::/16').isInSubnet(new Address6('fc00::/7')), true);
      should.equal(new Address6('::1/128').isInSubnet(new Address6('::/0')), true);
      should.equal(new Address6('2001::/16').isInSubnet(new Address6('fc00::/7')), false);
    });
  });

  describe('containment across address families', () => {
    // mask() is a bit string of the family's width, and the leading bits of
    // a 32-bit string can coincide with those of a 128-bit one: a00::1 and
    // 10.0.0.0/8 both mask to 00001010. An address of one family is never
    // inside a network of the other.
    const pairs: Array<[Address4 | Address6, Address4 | Address6]> = [
      [new Address6('a00::1'), new Address4('10.0.0.0/8')],
      [new Address4('10.0.0.1'), new Address6('a00::/8')],
      [new Address4('32.0.0.1'), new Address6('2000::/3')],
      [new Address6('::ffff:10.0.0.1'), new Address4('10.0.0.0/8')],
      [new Address4('10.0.0.1'), new Address6('::ffff:10.0.0.0/104')],
      [new Address4('0.0.0.0/0'), new Address6('::/0')],
      [new Address6('::/0'), new Address4('0.0.0.0/0')],
    ];

    it('isInSubnet is false for an address of the other family', () => {
      for (const [address, network] of pairs) {
        should.equal(
          address.isInSubnet(network),
          false,
          `${address.address} in ${network.address}`,
        );
      }
    });

    it('isHostInSubnet is false for an address of the other family', () => {
      for (const [address, network] of pairs) {
        should.equal(
          address.isHostInSubnet(network),
          false,
          `${address.address} in ${network.address}`,
        );
      }
    });

    it('still reports containment once the address is converted', () => {
      should.equal(
        new Address6('::ffff:10.0.0.1').to4().isInSubnet(new Address4('10.0.0.0/8')),
        true,
      );
      should.equal(
        Address6.fromAddress4('10.0.0.1').isInSubnet(new Address6('::ffff:10.0.0.0/104')),
        true,
      );
    });
  });
});
