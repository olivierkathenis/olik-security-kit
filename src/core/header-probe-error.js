export class HeaderProbeError extends Error {
  constructor(status) {
    const access = status === 401 || status === 403
    super(access ? 'Accès à la page HTTPS refusé' : 'Réponse HTTPS non exploitable')
    this.code = access ? 'acces_refuse' : 'reponse_http_invalide'
    this.status = status
  }
}
