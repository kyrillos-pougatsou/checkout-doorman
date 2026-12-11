/**
 * Compiled sets of e-mail domains with a fixed meaning for identity signals.
 *
 * `PRIVACY_RELAY_DOMAINS` are legitimate first-party forwarding services run
 * by browser / OS vendors. Their users are ordinary customers, so they are
 * never treated as burner addresses.
 *
 * `DISPOSABLE_DOMAINS` are public throwaway-inbox services. Lookups walk up
 * the label chain, so `inbox.mailinator.com` matches `mailinator.com`.
 */

export const PRIVACY_RELAY_DOMAINS: ReadonlySet<string> = new Set(['privaterelay.appleid.com', 'duck.com', 'mozmail.com']);

const DISPOSABLE_DOMAIN_LIST = `
027168.com 0815.ru 0clickemail.com 0wnd.net 0wnd.org
10mail.org 10minemail.com 10minutemail.co.za 10minutemail.com 10minutemail.de 10minutemail.net 10minutemail.org
1secmail.com 1secmail.net 1secmail.org 20minutemail.com 20minutemail.it 30minutemail.com 33mail.com
abyssmail.com anonbox.net anonymbox.com antispam.de any.pink armyspy.com
bccto.me binkmail.com bobmail.info boximail.com bugmenot.com burnermail.io byom.de
catchmail.io chacuo.net chammy.info chitthi.in clrmail.com cool.fr.nf courriel.fr.nf crazymailing.com cuvox.de
dayrep.com deadaddress.com despam.it despammed.com devnullmail.com dfgh.net digitalsanctuary.com discard.email
discardmail.com discardmail.de dispomail.eu disposableaddress.com disposableemailaddresses.com disposableinbox.com
dispose.it disposeamail.com disposemail.com dispostable.com dodgeit.com dodgit.com dodgit.org dontreg.com
dontsendmespam.de dropjar.com dropmail.me dump-email.info dumpandjunk.com dumpmail.de dumpyemail.com
e4ward.com einrot.com email-fake.com emailfake.com emailias.com emailigo.de emailinfive.com emaillime.com
emailmiser.com emailondeck.com emailsensei.com emailtemporanea.com emailtemporanea.net emailtemporario.com.br
emailthe.net emailtmp.com emailto.de emailwarden.com emailxfer.com emltmp.com esiix.com
fakeinbox.com fakeinformation.com fakemail.fr fakemailgenerator.com fakemailz.com fexbox.org fexpost.com
filzmail.com fizmail.com fleckens.hu frapmail.com
garliclife.com getairmail.com getnada.com gishpuppy.com givmail.com great-host.in greensloth.com grr.la gsrv.co.uk
guerrillamail.biz guerrillamail.com guerrillamail.de guerrillamail.info guerrillamail.net guerrillamail.org
guerrillamailblock.com gustr.com
haltospam.com harakirimail.com hidemail.de hidzz.com hmamail.com hochsitze.com hulapla.de
ieatspam.eu ieatspam.info ihateyoualot.info iheartspam.org imails.info inboxalias.com inboxbear.com inboxclean.com
inboxclean.org inboxkitten.com incognitomail.com incognitomail.net incognitomail.org insorg-mail.info ipoo.org
irish2me.com
jetable.com jetable.fr.nf jetable.net jetable.org jnxjn.com jourrapide.com junk1e.com
kasmail.com kaspop.com keepmymail.com killmail.com killmail.net klassmaster.com klzlk.com kulturbetrieb.info
kurzepost.de
letthemeatspam.com lifebyfood.com link2mail.net linshiyouxiang.net litedrop.com lookugly.com lortemail.dk lr78.com
lroid.com luxusmail.org
maboard.com mail-temp.com mail-temporaire.fr mail4trash.com mailbidon.com mailbiz.biz mailblocks.com
mailbucket.org mailcatch.com maildrop.cc maileater.com mailexpire.com mailforspam.com mailfreeonline.com
mailhazard.com mailhazard.us mailhz.me mailimate.com mailin8r.com mailinater.com mailinator.com mailinator.net
mailinator.org mailinator.us mailinator2.com mailincubator.com mailismagic.com mailme.lv mailmetrash.com
mailmoat.com mailnesia.com mailnull.com mailpick.biz mailpoof.com mailquack.com mailrock.biz mailsac.com
mailscrap.com mailseal.de mailshell.com mailsiphon.com mailslite.com mailtemp.info mailtemporaire.com
mailtemporaire.fr mailto.plus mailtothis.com mailzilla.com mailzilla.org mega.zik.dj meltmail.com merepost.com
messagebeamer.de mierdamail.com mintemail.com minuteinbox.com moakt.cc moakt.co moakt.com moakt.ws mohmal.com
moncourrier.fr.nf monemail.fr.nf monmail.fr.nf mt2009.com mt2014.com mt2015.com mvrht.com mvrht.net mytemp.email
mytempemail.com mytempmail.com mytrashmail.com
nada.email nada.ltd nobulk.com noclickemail.com nogmailspam.info nomail.xl.cx nomail2me.com nomorespamemails.com
nospam.ze.tc nospam4.us nospamfor.us nospamthanks.info notmailinator.com notsharingmy.info nowmymail.com
nurfuerspam.de nwldx.com nwytg.com nwytg.net
objectmail.com obobbo.com oneoffemail.com onewaymail.com oopi.org ordinaryamerican.net otherinbox.com
ourklips.com outlawspam.com ovpn.to owlpic.com
pancakemail.com pjjkp.com pokemail.net politikerclub.de poofy.org pookmail.com proxymail.eu prtnx.com punkass.com
putthisinyourspamdatabase.com
quickinbox.com
rcpt.at reallymymail.com recode.me reconmail.com recursor.net regbypass.com rejectmail.com rhyta.com rklips.com
rmqkr.net robot-mail.com rover.info rppkn.com rtrtr.com
s0ny.net safersignup.de safetymail.info safetypost.de sandelf.de saynotospams.com selfdestructingmail.com
sendspamhere.com sharklasers.com shiftmail.com shitmail.me shortmail.net skeefmail.com slaskpost.se slopsbox.com
smailpro.com smellfear.com snakemail.com sneakemail.com sofimail.com sofort-mail.de sogetthis.com soodonims.com
spam.la spam.su spam4.me spamavert.com spambob.com spambob.net spambob.org spambog.com spambog.de spambog.ru
spambooger.com spambox.info spambox.us spamcannon.com spamcannon.net spamcero.com spamcon.org spamcorptastic.com
spamday.com spamdecoy.net spamex.com spamfree24.com spamfree24.de spamfree24.eu spamfree24.info spamfree24.net
spamfree24.org spamgourmet.com spamgourmet.net spamgourmet.org spamherelots.com spamhereplease.com spamhole.com
spamify.com spaminator.de spamkill.info spaml.com spaml.de spammotel.com spamobox.com spamoff.de spamslicer.com
spamspot.com spamstack.net spamthisplease.com spamtrail.com spamtroll.net speed.1s.fr streetwisemail.com
superrito.com suremail.info
tafmail.com teleworm.us temp-mail.com temp-mail.io temp-mail.org temp-mail.ru tempail.com tempalias.com
tempe-mail.com tempemail.co.za tempemail.com tempemail.net tempinbox.co.uk tempinbox.com tempm.com tempmail.com
tempmail.de tempmail.dev tempmail.net tempmail.ninja tempmail.plus tempmail.us.com tempmailaddress.com
tempmailo.com tempomail.fr temporarily.de temporarioemail.com.br temporaryemail.net temporaryemail.us
temporaryforwarding.com temporaryinbox.com temporarymailaddress.com tempr.email tempsky.com thankyou2010.com
thanksnospam.info thisisnotmyrealemail.com throwam.com throwawayemailaddress.com throwawaymail.com tilien.com
tittbit.in tizi.com tmail.ws tmails.net tmpbox.net tmpeml.com tmpmail.net tmpmail.org tmpnator.live toomail.biz
topranklist.de tradermail.info trash-mail.at trash-mail.com trash-mail.de trash2009.com trashdevil.com
trashemail.de trashmail.at trashmail.com trashmail.de trashmail.io trashmail.me trashmail.net trashmail.org
trashmail.ws trashmailer.com trashymail.com trashymail.net turual.com twinmail.de tyldd.com
uggsrock.com upliftnow.com uplipht.com
venompen.com veryrealemail.com viditag.com viewcastmedia.com vomoto.com
webm4il.info wegwerf-email.net wegwerfadresse.de wegwerfemail.de wegwerfmail.de wegwerfmail.net wegwerfmail.org
wh4f.org whyspam.me willselfdestruct.com winemaven.info wronghead.com wuzup.net wuzupmail.net wwjmp.com
xagloo.com xemaps.com xents.com xmaily.com xojxe.com xoxy.net
yep.it yogamaven.com yoggm.com yopmail.com yopmail.fr yopmail.net yuurok.com
zehnminutenmail.de zetmail.com zippymail.info zoemail.org zomg.info
`;

export const DISPOSABLE_DOMAINS: ReadonlySet<string> = (() => {
  const set = new Set<string>();
  for (const domain of DISPOSABLE_DOMAIN_LIST.split(/\s+/)) {
    if (domain !== '' && !PRIVACY_RELAY_DOMAINS.has(domain)) set.add(domain);
  }
  return set;
})();

/** True when `domain` or one of its parent domains is in `set`. */
export function domainOrParentIn(set: ReadonlySet<string>, domain: string): boolean {
  let candidate = domain;
  for (;;) {
    if (set.has(candidate)) return true;
    const dot = candidate.indexOf('.');
    if (dot < 0) return false;
    candidate = candidate.slice(dot + 1);
    // A bare top-level label is never a registered service domain.
    if (!candidate.includes('.')) return false;
  }
}
